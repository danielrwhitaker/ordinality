//! Structured CLI diagnostic formatting for [`CliError`], [`KernelError`],
//! and [`KeyStoreError`].
//!
//! Every user-facing error emitted by `ord` passes through [`CliDiagnostic`]
//! so terminal stderr and `--json` error envelopes speak plain language, never
//! leak Rust `Debug` syntax or internal enum names, never expose secret key
//! material (Requirement 7.9), and escape terminal control bytes in both
//! `summary` and `hint` (Requirement 18.3).

use std::io::ErrorKind;
use std::path::Path;

use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::error::{
    ArtifactError, DecodeError, DelegationError, KernelError, PrimitiveError, ProofError, SigError,
};
use pqvcs_kernel::identity::KeyState;
use pqvcs_keystore::KeyStoreError;

use crate::display::{escape, escape_controls, shell_quote};
use crate::error::CliError;

/// Maximum number of untrusted bytes shown in a diagnostic message.
const SHOW_LIMIT: usize = 64;

/// A structured, user-facing CLI diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliDiagnostic {
    /// Concise, plain-language summary of what failed.
    pub summary: String,
    /// Optional actionable next step or recovery hint.
    pub hint: Option<String>,
}

impl CliDiagnostic {
    /// Constructs a diagnostic, sanitizing any unsafe terminal control
    /// characters in `summary` and `hint`.
    pub fn new(summary: impl Into<String>, hint: Option<impl Into<String>>) -> Self {
        Self {
            summary: escape_controls(&summary.into()),
            hint: hint.map(|h| escape_controls(&h.into())),
        }
    }

    /// Constructs a diagnostic with no recovery hint.
    pub fn summary_only(summary: impl Into<String>) -> Self {
        Self::new(summary, None::<String>)
    }

    /// Constructs a diagnostic with a recovery hint.
    pub fn with_hint(summary: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::new(summary, Some(hint))
    }

    /// Renders this diagnostic for human terminal stderr output.
    ///
    /// Prints `ord: <summary>` and, when a hint is present, a second line
    /// formatted as `hint: <hint>`.
    pub fn render_terminal(&self) -> String {
        match &self.hint {
            Some(hint) => format!("ord: {}\nhint: {hint}", self.summary),
            None => format!("ord: {}", self.summary),
        }
    }
}

impl From<&CliError> for CliDiagnostic {
    fn from(error: &CliError) -> Self {
        format_cli_diagnostic(error)
    }
}

/// Formats any [`CliError`] into a structured [`CliDiagnostic`].
pub(crate) fn format_cli_diagnostic(error: &CliError) -> CliDiagnostic {
    match error {
        CliError::NoRepository => CliDiagnostic::with_hint(
            "not in an ord repository (no .ord directory here or above)",
            "run 'ord init' to create a repository here, or pass '-C <dir>' to target an existing repository",
        ),
        CliError::RepositoryExists(path) => CliDiagnostic::with_hint(
            format!("a repository already exists at {}", escape_path(path)),
            format!(
                "if it is an empty directory left by an interrupted init, remove it by running 'rmdir .ord' in {}",
                escape_path(containing_dir(path))
            ),
        ),
        CliError::Config { key, value } => CliDiagnostic::with_hint(
            format!(
                "invalid config entry {} = {}",
                escape(key.as_bytes()),
                escape(value.as_bytes())
            ),
            "open and fix '.ord/config' or your preferences file directly (run 'ord config path' to locate the active config files)",
        ),
        CliError::ConfigUnknownKey(key) => CliDiagnostic::with_hint(
            format!("unknown config key '{}'", escape(key.as_bytes())),
            "run 'ord config list' to see supported configuration keys",
        ),
        CliError::ConfigImmutable { key, reason } => CliDiagnostic::with_hint(
            format!("config key '{key}' cannot be changed after repository initialization: {reason}"),
            "create a new repository with 'ord init' if you need a different setting",
        ),
        err @ CliError::Locked { holder_pid, .. } => {
            let hint = match holder_pid {
                Some(pid) => format!(
                    "OS file locks release automatically when the holding process exits (do not delete '.ord/lock'); wait for pid {pid} to finish, inspect that process, or retry with '--lock-timeout'"
                ),
                None => "OS file locks release automatically when the holding process exits (do not delete '.ord/lock'); wait for the other 'ord' command to finish or retry with '--lock-timeout'".to_owned(),
            };
            CliDiagnostic::with_hint(err.to_string(), hint)
        }
        CliError::Kernel(err) => format_kernel_diagnostic(err),
        CliError::KeyStore(err) => format_keystore_diagnostic(err),
        CliError::KeyStoreInWorkingCopy {
            key_dir,
            repo_root,
            guidance,
        } => CliDiagnostic::with_hint(
            format!("refusing to use key store {key_dir} inside working copy {repo_root}"),
            guidance.clone(),
        ),
        CliError::NothingToSave => CliDiagnostic::with_hint(
            "nothing to save",
            "edit files in the working copy or run 'ord status' to see current changes",
        ),
        CliError::ProofNothingToCapture => CliDiagnostic::with_hint(
            "no uncommitted working-copy changes to include in proof",
            "ord proof create captures uncommitted working-copy edits rather than already-saved revisions; edit a file in the working copy or run 'ord status' to check current changes",
        ),
        CliError::AgentNoVerify => CliDiagnostic::with_hint(
            "refusing --no-verify during an agent run: repository hooks are mandatory for agents",
            "retry the command without '--no-verify'",
        ),
        CliError::AgentGcForce => CliDiagnostic::with_hint(
            "refusing 'ord gc --force' inside an agent run; kept all objects, temp files, and sidecars untouched",
            "run 'ord doctor' or re-run 'ord gc --force' outside the agent run",
        ),
        CliError::GcBlocked(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord doctor' to inspect blocking items, or re-run 'ord gc --force' outside an agent run",
        ),
        CliError::HookFailed {
            stage,
            hook,
            reason,
        } => CliDiagnostic::with_hint(
            format!(
                "{} hook '{}' failed: {}",
                escape(stage.as_bytes()),
                escape(hook.as_bytes()),
                escape(reason.as_bytes())
            ),
            "fix the issue reported by the hook and retry, or pass '--no-verify' outside an agent run",
        ),
        CliError::Proof(msg) => CliDiagnostic::with_hint(
            format!("proof creation failed: {msg}"),
            "check the requested revision or output path and retry 'ord proof create'",
        ),
        CliError::NothingToUndo => CliDiagnostic::with_hint(
            "nothing to undo",
            "run 'ord op log' to inspect recorded operations",
        ),
        CliError::NothingToRedo => CliDiagnostic::with_hint(
            "nothing to redo",
            "run 'ord op log' to see the current operation state",
        ),
        CliError::PathNotFound(path) => CliDiagnostic::with_hint(
            format!("path not found: {}", escape(path)),
            "run 'ord status' or 'ord file list' to check tracked and working-copy paths",
        ),
        CliError::RestoreFromWorkingCopy => CliDiagnostic::with_hint(
            "cannot restore from the working copy (@)",
            "pass '--from @-' or omit '--from' to restore from the parent revision",
        ),
        CliError::PathConflicted(path) => {
            let escaped = escape(path);
            CliDiagnostic::with_hint(
                format!("path is conflicted: {escaped}"),
                format!(
                    "run `ord resolve --list` or `ord resolve --extract <dest> --side <side> {}` to inspect conflict sides",
                    shell_quote(&escaped)
                ),
            )
        }
        CliError::BinaryFile(path) => CliDiagnostic::with_hint(
            format!("cannot annotate binary file: {}", escape(path)),
            "use 'ord diff' or 'ord file show' to inspect non-text files",
        ),
        CliError::UnknownRevision(rev) => CliDiagnostic::with_hint(
            format!("unknown revision {}", escape(rev.as_bytes())),
            "run 'ord log' to list valid revisions",
        ),
        CliError::InvalidPattern(msg) => CliDiagnostic::with_hint(
            format!("invalid pattern: {msg}"),
            "check the pattern syntax and retry",
        ),
        CliError::InvalidRevset(msg) => CliDiagnostic::with_hint(
            format!("invalid revset: {msg}"),
            "run 'ord log' to inspect revisions and check revset syntax",
        ),
        CliError::InvalidTemplate(msg) => CliDiagnostic::with_hint(
            format!("invalid log template: {msg}"),
            "run 'ord help templates' to see supported log template placeholders and syntax",
        ),
        CliError::AmbiguousRevision { prefix, candidates } => CliDiagnostic::with_hint(
            format!(
                "ambiguous revision {}: {}",
                escape(prefix.as_bytes()),
                candidates.join(", ")
            ),
            "specify a longer revision prefix from 'ord log'",
        ),
        CliError::UnknownRun(run) => CliDiagnostic::with_hint(
            format!("unknown agent run {}", escape(run.as_bytes())),
            "run 'ord agent list' to see recorded agent runs",
        ),
        CliError::PathNotChangedByRun { path, run } => CliDiagnostic::with_hint(
            format!(
                "path {} was not changed by agent run {}",
                escape(path),
                escape(run.as_bytes())
            ),
            format!(
                "run 'ord agent show {}' to see paths changed by that run",
                escape(run.as_bytes())
            ),
        ),
        CliError::UndoRunExistingConflict { path } => CliDiagnostic::with_hint(
            format!("undo --run refused at {path}"),
            "resolve the existing conflict with 'ord resolve', then run 'ord save'",
        ),
        CliError::PathNotChangedByRevision { path, revision } => CliDiagnostic::with_hint(
            format!(
                "path {} was not changed by revision {}",
                escape(path),
                escape(revision.as_bytes())
            ),
            format!(
                "run 'ord show {}' to see paths changed by that revision",
                escape(revision.as_bytes())
            ),
        ),
        CliError::UndoRevisionExistingConflict { path } => CliDiagnostic::with_hint(
            format!("undo --revision refused at {path}"),
            "resolve the existing conflict with 'ord resolve', then run 'ord save'",
        ),
        CliError::UndoRevision(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord log' to inspect revision parents, or pass '--parent <N>' for a merge revision",
        ),
        CliError::NotConflicted { path, conflicted } => CliDiagnostic::with_hint(
            format_not_conflicted(path, conflicted),
            "run 'ord resolve --list' to see conflicted paths",
        ),
        CliError::Resolve(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord resolve --list' to inspect current conflicts",
        ),
        CliError::Integrate(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord status' or 'ord log' to inspect repository state before retrying",
        ),
        CliError::Apply(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "check the patch file and working-copy state with 'ord status', then retry",
        ),
        CliError::Editor(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "set VISUAL or EDITOR, or pass '-m <message>' directly",
        ),
        CliError::Tag(msg) => {
            CliDiagnostic::with_hint(msg.clone(), "run 'ord tag list' to inspect existing tags")
        }
        CliError::Workspace(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord workspace list' to inspect workspaces tracked in this repository",
        ),
        CliError::StaleWorkspace { workspace } => CliDiagnostic::with_hint(
            format!(
                "workspace '{}' working copy is stale",
                escape(workspace.as_bytes())
            ),
            "run 'ord workspace update-stale' to update this working copy to its current revision",
        ),
        CliError::WorkspaceForgotten(workspace) => CliDiagnostic::with_hint(
            format!(
                "workspace '{}' has been forgotten from the repository",
                escape(workspace.as_bytes())
            ),
            "run 'ord workspace list' from another workspace, or recreate it with 'ord workspace add'",
        ),
        CliError::Branch(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord branch list' to inspect existing local branches",
        ),
        CliError::Switch(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord branch list' or 'ord status' to inspect branches and working-copy state",
        ),
        CliError::Shelve(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord shelve list' or 'ord status' to inspect local shelves and working-copy edits",
        ),
        CliError::Stash(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord stash list' or 'ord status' to inspect signed stashes and working-copy edits",
        ),
        CliError::Key(msg) => {
            CliDiagnostic::with_hint(msg.clone(), "run 'ord key list' to inspect configured keys")
        }
        CliError::UntrustedSigner { key_ids } => CliDiagnostic::with_hint(
            format!("untrusted signer key(s): {}", key_ids.join(", ")),
            untrusted_signer_hint(key_ids),
        ),
        CliError::Rehearse(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "check the arguments passed to 'ord rehearse' and retry",
        ),
        CliError::Forge(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "check your Git remote, forge CLI authentication (`gh`/`glab`), or pass `--forge`/`--repo` explicitly",
        ),
        CliError::Bisect(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord bisect status' to inspect bisect state or 'ord bisect reset' to end the session",
        ),
        CliError::BisectInProgress => CliDiagnostic::with_hint(
            "a bisect session is in progress; your bisect state and working copy were kept unchanged",
            "run 'ord bisect reset' to end the session before running this command",
        ),
        CliError::AgentEnv(msg) => CliDiagnostic::with_hint(
            format!("agent environment: {msg}"),
            "unset both ORD_AGENT_RUN and ORD_AGENT_KEY outside an agent run, or launch via 'ord agent'",
        ),
        CliError::DeadRunRecovery => CliDiagnostic::with_hint(
            "a dead agent run needs recovery by a device-mode writing command, or by an agent whose own delegating device key is available",
            "run 'ord agent close' outside the agent first",
        ),
        CliError::AgentWindow => CliDiagnostic::with_hint(
            "the agent run's delegation is not valid now",
            "start a new 'ord agent' session with a fresh delegation window",
        ),
        CliError::AgentScopeViolation {
            paths,
            allow_patterns,
            deny_patterns,
        } => CliDiagnostic::with_hint(
            format_agent_scope_summary(paths, allow_patterns, deny_patterns),
            format_agent_scope_hint(paths),
        ),
        CliError::BadAgentArgs(msg) => CliDiagnostic::with_hint(
            format!("invalid agent arguments: {msg}"),
            "run 'ord agent --help' to see valid options",
        ),
        CliError::UnknownAgentProfile(profile) => CliDiagnostic::with_hint(
            format!("unknown agent profile '{}'", escape(profile.as_bytes())),
            "run 'ord agent policy' to inspect configured agent profiles and guardrails",
        ),
        CliError::NeedsYes => CliDiagnostic::with_hint(
            "refusing to apply without confirmation",
            "pass --yes to confirm non-interactive execution",
        ),
        CliError::Verify { position, reason } => CliDiagnostic::with_hint(
            format!("verification failed at operation {position}: {reason}"),
            "keep .ord intact; run 'ord verify --repair --dry-run' to check if the operation log prefix can be salvaged, or run 'ord bugreport' to collect sanitized diagnostics",
        ),
        CliError::ProofShowInvalid(msg) => CliDiagnostic::with_hint(
            format!("invalid proof bundle: {msg}"),
            "check that the file is a valid proof bundle created by 'ord proof create'",
        ),
        CliError::RecordedThenFailed { op, source } => {
            let inner = format_cli_diagnostic(source);
            let escaped_op = escape(op.as_bytes());
            CliDiagnostic::with_hint(
                format!(
                    "recorded operation {escaped_op}; follow-up step failed: {}",
                    inner.summary
                ),
                "run 'ord undo' to take it back",
            )
        }
        CliError::Git {
            command,
            status,
            stderr,
        } => {
            let exit_status =
                status.map_or_else(|| "unavailable".to_owned(), |code| code.to_string());
            CliDiagnostic::with_hint(
                format!(
                    "Git command '{}' failed (exit status {exit_status}): {}",
                    escape(command.as_bytes()),
                    escape(stderr.as_bytes())
                ),
                "review the Git error above and retry",
            )
        }
        CliError::GitOwnershipRefused(msg) => CliDiagnostic::with_hint(
            format!("Git refused this repository: {}", escape(msg.as_bytes())),
            "add the repository to Git's safe.directory or fix ownership, then run 'ord git sync'",
        ),
        CliError::GitData(msg) => CliDiagnostic::with_hint(
            format!("invalid Git data: {msg}"),
            "check the Git repository and its configuration, then retry",
        ),
        CliError::GitBusy => CliDiagnostic::with_hint(
            "Git refs kept changing",
            "wait for other Git commands to finish, then run 'ord git sync'",
        ),
        CliError::GitInProgress(op) => CliDiagnostic::with_hint(
            format!("Git {op} is in progress"),
            "finish or abort it in Git, or pass '--force' to proceed",
        ),
        CliError::NotColocatable(reason) => CliDiagnostic::with_hint(
            format!("cannot colocate with Git: {reason}"),
            "use a regular Git clone or keep using ord without Git",
        ),
        CliError::NotColocated => CliDiagnostic::with_hint(
            "repository is not colocated with Git",
            "run 'ord git colocate' to set up Git colocation",
        ),
        CliError::HostedEnrollment(msg) => CliDiagnostic::with_hint(
            format!("hosted enrollment failed: {msg}"),
            "check the enrollment configuration and retry",
        ),
        CliError::CorruptLocalMetadata { path, reason } => CliDiagnostic::with_hint(
            format!(
                "corrupt local metadata {}: {}",
                escape_path(path),
                escape_controls(reason)
            ),
            "run 'ord doctor' to inspect repository health, or 'ord verify --repair --dry-run' and 'ord verify --repair' to rebuild damaged local metadata",
        ),
        CliError::Io { path, source } => CliDiagnostic::with_hint(
            format!("{}: {}", escape_path(path), format_io_summary(source)),
            io_recovery_hint(source),
        ),
        CliError::ProofCreate { .. } => CliDiagnostic::summary_only("proof creation failed"),
        CliError::ProofVerify { .. } => CliDiagnostic::summary_only("proof verification failed"),
        CliError::JsonUnsupported { command } => CliDiagnostic::with_hint(
            format!("command '{command}' does not support --json output"),
            "re-run without '--json' for human-readable or raw output",
        ),
        CliError::RehearseExit { exit_code } => {
            CliDiagnostic::summary_only(format!("rehearsal exited with status {exit_code}"))
        }
        CliError::DoctorExit { exit_code } => {
            CliDiagnostic::summary_only(format!("doctor exited with status {exit_code}"))
        }
    }
}

/// Translates any [`KernelError`] into a plain-language [`CliDiagnostic`].
pub(crate) fn format_kernel_diagnostic(error: &KernelError) -> CliDiagnostic {
    match error {
        KernelError::Decode(decode) => format_decode_diagnostic(decode),
        KernelError::UnsupportedAlgorithm(alg) => CliDiagnostic::with_hint(
            format!(
                "unsupported hash algorithm '{}'",
                escape_truncated(alg.as_bytes())
            ),
            "use a repository configured with SHA-384 or SHA-512, or upgrade 'ord'",
        ),
        KernelError::NotFound(id) => CliDiagnostic::with_hint(
            format!("repository object {id} is missing from local storage"),
            "run 'ord verify' to inspect repository integrity",
        ),
        KernelError::Integrity(id) => CliDiagnostic::with_hint(
            format!("integrity check failed for repository object {id}"),
            "the stored object is corrupted; run 'ord verify' and restore from a known-good backup",
        ),
        KernelError::InvalidParams(msg) => CliDiagnostic::with_hint(
            format!("invalid operation parameters: {msg}"),
            "retry the command; if the problem persists, please report a bug",
        ),
        KernelError::Signature(sig) => format_sig_diagnostic(sig),
        KernelError::ProfileMismatch { expected, found } => CliDiagnostic::with_hint(
            format!(
                "cryptographic profile mismatch: expected '{}' profile, found '{}'",
                profile_label(*expected),
                escape_truncated(found)
            ),
            "ensure the key and repository use the same profile (check 'ord config get profile')",
        ),
        KernelError::DuplicateEntry { entry_id, .. } => CliDiagnostic::with_hint(
            format!("log entry {} is already recorded", escape(entry_id.as_bytes())),
            "run 'ord log' or 'ord op log' to confirm the operation is already present",
        ),
        KernelError::KeyState { key, state } => CliDiagnostic::with_hint(
            format!(
                "signing key {} is {} at this point in history",
                hex::encode(key.as_bytes()),
                key_state_label(*state)
            ),
            "run 'ord key list' to inspect keys or rotate to a valid signing key",
        ),
        KernelError::Delegation(del) => format_delegation_diagnostic(del),
        KernelError::Proof(proof) => format_proof_diagnostic(proof),
        KernelError::Certificate(reason) => CliDiagnostic::with_hint(
            format!("log key certificate check failed: {reason}"),
            "verify the repository's trust configuration and run 'ord verify'",
        ),
        KernelError::Policy(reason) => CliDiagnostic::with_hint(
            format!("repository policy check failed: {reason}"),
            "check the repository policy and signers with 'ord key list' or 'ord verify'",
        ),
        KernelError::BrokenChain { position } => CliDiagnostic::with_hint(
            format!("operation log chain is broken at operation {position}"),
            "run 'ord verify' to inspect the operation log and restore from a backup if corrupted",
        ),
        KernelError::Corrupt { index } => CliDiagnostic::with_hint(
            format!("operation log storage is corrupted at entry {index}"),
            "run 'ord verify' to assess the damage and restore from a backup",
        ),
        KernelError::AppendRollbackUncertain { source, rollback } => CliDiagnostic::with_hint(
            format!(
                "failed to record operation ({}) and could not confirm rollback ({})",
                format_io_summary(source),
                format_io_summary(rollback)
            ),
            "run 'ord status' and 'ord verify' before retrying to check whether the operation was recorded",
        ),
        KernelError::AppendStateUncertain => CliDiagnostic::with_hint(
            "operation log state is uncertain after an earlier failed write",
            "run 'ord status' and 'ord verify' before retrying",
        ),
        KernelError::ProductionProfile => CliDiagnostic::with_hint(
            "this operation is disabled when the production profile is active",
            "use a production-compatible command or run in a non-production test environment",
        ),
        KernelError::SecretKey(reason) => CliDiagnostic::with_hint(
            format!("secret key could not be loaded: {reason}"),
            "check your key file or 'ORD_KEY_DIR' setting; if the key is damaged, restore it from backup",
        ),
        KernelError::Artifact(artifact) => format_artifact_diagnostic(artifact),
        KernelError::ContextUnavailable => CliDiagnostic::with_hint(
            "ML-DSA context-string signing is not available in this build",
            "use a full default build of 'ord' or a repository profile supported by this build",
        ),
        KernelError::Io(source) => CliDiagnostic::with_hint(
            format!("repository storage I/O error: {}", format_io_summary(source)),
            io_recovery_hint(source),
        ),
    }
}

/// Translates any [`PrimitiveError`] into a plain-language [`CliDiagnostic`].
pub(crate) fn format_primitive_diagnostic(error: &PrimitiveError) -> CliDiagnostic {
    match error {
        PrimitiveError::Decode(decode) => format_decode_diagnostic(decode),
        PrimitiveError::UnsupportedAlgorithm(alg) => CliDiagnostic::with_hint(
            format!(
                "unsupported hash algorithm '{}'",
                escape_truncated(alg.as_bytes())
            ),
            "use a repository configured with SHA-384 or SHA-512, or upgrade 'ord'",
        ),
        PrimitiveError::InvalidParams(msg) => CliDiagnostic::with_hint(
            format!("invalid operation parameters: {msg}"),
            "retry the command; if the problem persists, please report a bug",
        ),
        PrimitiveError::Signature(sig) => format_sig_diagnostic(sig),
        PrimitiveError::ProfileMismatch { expected, found } => CliDiagnostic::with_hint(
            format!(
                "cryptographic profile mismatch: expected '{}' profile, found '{}'",
                profile_label(*expected),
                escape_truncated(found)
            ),
            "ensure the key and repository use the same profile (check 'ord config get profile')",
        ),
        PrimitiveError::KeyState { key, state } => CliDiagnostic::with_hint(
            format!(
                "signing key {} is {} at this point in history",
                hex::encode(key.as_bytes()),
                key_state_label(*state)
            ),
            "run 'ord key list' to inspect keys or rotate to a valid signing key",
        ),
        PrimitiveError::Delegation(del) => format_delegation_diagnostic(del),
        PrimitiveError::Proof(proof) => format_proof_diagnostic(proof),
        PrimitiveError::SecretKey(reason) => CliDiagnostic::with_hint(
            format!("secret key could not be loaded: {reason}"),
            "check your key file or 'ORD_KEY_DIR' setting; if the key is damaged, restore it from backup",
        ),
        PrimitiveError::Artifact(artifact) => format_artifact_diagnostic(artifact),
        PrimitiveError::ContextUnavailable => CliDiagnostic::with_hint(
            "ML-DSA context-string signing is not available in this build",
            "use a full default build of 'ord' or a repository profile supported by this build",
        ),
        PrimitiveError::Io(source) => CliDiagnostic::with_hint(
            format!("repository storage I/O error: {}", format_io_summary(source)),
            io_recovery_hint(source),
        ),
    }
}

/// Translates any [`KeyStoreError`] into a plain-language [`CliDiagnostic`].
pub(crate) fn format_keystore_diagnostic(error: &KeyStoreError) -> CliDiagnostic {
    match error {
        KeyStoreError::NoLocation => CliDiagnostic::with_hint(
            "no device key directory was found",
            no_location_hint(),
        ),
        KeyStoreError::Unreadable { entry, source } => CliDiagnostic::with_hint(
            format!(
                "could not read device key '{}': {}",
                escape(entry.as_bytes()),
                format_io_summary(source)
            ),
            "check permissions on the key file and directory, or set ORD_KEY_DIR to a readable private directory",
        ),
        KeyStoreError::Damaged { entry } => CliDiagnostic::with_hint(
            format!(
                "device key '{}' is damaged or incomplete",
                escape(entry.as_bytes())
            ),
            "restore the key file from backup, or if nothing was signed with it, remove it and retry to generate a new key",
        ),
        KeyStoreError::Permissions { path } => CliDiagnostic::with_hint(
            format!(
                "key path '{}' is accessible by group or others",
                escape_path(path)
            ),
            "restrict permissions to the owner only (chmod 600 for key files, chmod 700 for the key directory)",
        ),
        KeyStoreError::WrongOwner { path } => CliDiagnostic::with_hint(
            format!("key path '{}' is owned by a different user", escape_path(path)),
            "fix ownership so it belongs to your user, or set ORD_KEY_DIR to a private directory you own",
        ),
        KeyStoreError::Kernel(err) => format_primitive_diagnostic(err),
        KeyStoreError::Io { path, source } => CliDiagnostic::with_hint(
            format!(
                "key store I/O error at '{}': {}",
                escape_path(path),
                format_io_summary(source)
            ),
            "check that the key directory exists and is writable, or set ORD_KEY_DIR to a private writable directory",
        ),
        KeyStoreError::NoAtomicCreate { entry, dir, source } => CliDiagnostic::with_hint(
            format!(
                "cannot safely create device key '{}' in '{}': filesystem lacks atomic creation ({})",
                escape(entry.as_bytes()),
                escape_path(dir),
                format_io_summary(source)
            ),
            "set ORD_KEY_DIR to a private directory on a local filesystem that supports atomic file creation",
        ),
        KeyStoreError::PublicationUncertain { entry, dir, source } => CliDiagnostic::with_hint(
            format!(
                "device key '{}' in '{}' was written, but directory durability could not be confirmed ({})",
                escape(entry.as_bytes()),
                escape_path(dir),
                format_io_summary(source)
            ),
            "retry the command so 'ord' can load the existing key safely, or check the filesystem hosting ORD_KEY_DIR",
        ),
        KeyStoreError::Backend { backend, reason } => CliDiagnostic::with_hint(
            format!(
                "signer backend '{}' failed: {}",
                escape(backend.as_bytes()),
                escape(reason.as_bytes())
            ),
            "check signer backend configuration, key URI, and helper credentials or permissions",
        ),
    }
}

fn format_decode_diagnostic(error: &DecodeError) -> CliDiagnostic {
    match error {
        DecodeError::TrailingBytes => CliDiagnostic::with_hint(
            "stored repository data has unexpected trailing bytes",
            "run 'ord verify' to check repository integrity",
        ),
        DecodeError::Truncated => CliDiagnostic::with_hint(
            "stored repository data is incomplete or truncated",
            "run 'ord verify' to check repository integrity",
        ),
        DecodeError::UnknownRecord { tag } => CliDiagnostic::with_hint(
            format!("unrecognized record format '{}'", escape_truncated(tag)),
            "upgrade 'ord' if this repository was created by a newer version, or run 'ord verify'",
        ),
        DecodeError::LengthExceedsInput => CliDiagnostic::with_hint(
            "stored repository data has an invalid length field",
            "run 'ord verify' to check repository integrity",
        ),
        DecodeError::CountExceedsInput => CliDiagnostic::with_hint(
            "stored repository data has an invalid item count",
            "run 'ord verify' to check repository integrity",
        ),
        DecodeError::InvalidValue { field } => CliDiagnostic::with_hint(
            format!("stored repository data has an invalid value in field '{field}'"),
            "run 'ord verify' to check repository integrity",
        ),
    }
}

fn format_decode_reason(error: &DecodeError) -> String {
    match error {
        DecodeError::TrailingBytes => "unexpected trailing bytes".to_owned(),
        DecodeError::Truncated => "incomplete or truncated data".to_owned(),
        DecodeError::UnknownRecord { tag } => {
            format!("unrecognized record format '{}'", escape_truncated(tag))
        }
        DecodeError::LengthExceedsInput => "invalid length field".to_owned(),
        DecodeError::CountExceedsInput => "invalid item count".to_owned(),
        DecodeError::InvalidValue { field } => format!("invalid value in field '{field}'"),
    }
}

fn format_sig_diagnostic(error: &SigError) -> CliDiagnostic {
    match error {
        SigError::Malformed => CliDiagnostic::with_hint(
            "signature or public key data is malformed",
            "run 'ord verify' to check repository signatures and key files",
        ),
        SigError::AlgorithmMismatch => CliDiagnostic::with_hint(
            "signature algorithm does not match the record's declared algorithm",
            "run 'ord verify' to inspect the affected record",
        ),
        SigError::KeyIdMismatch => CliDiagnostic::with_hint(
            "record key ID does not match the signing public key",
            "run 'ord verify' to inspect signers in '.ord/signers'",
        ),
        SigError::MlDsaFailed | SigError::EcdsaFailed | SigError::StrictFailed => {
            CliDiagnostic::with_hint(
                "cryptographic signature verification failed",
                "run 'ord verify' to check whether repository data was modified or corrupted",
            )
        }
    }
}

fn format_delegation_diagnostic(error: &DelegationError) -> CliDiagnostic {
    match error {
        DelegationError::NotCovered { reason } => CliDiagnostic::with_hint(
            format!("agent delegation does not authorize this action ({reason})"),
            "start a new 'ord agent' session with a policy that covers this action",
        ),
        DelegationError::OutsideWindow => CliDiagnostic::with_hint(
            "the agent delegation is outside its valid time window",
            "start a new 'ord agent' run with a fresh delegation window",
        ),
        DelegationError::TooLong => CliDiagnostic::with_hint(
            "agent delegation duration exceeds the 7-day maximum",
            "retry with a shorter '--hours' duration (at most 168 hours)",
        ),
        DelegationError::BadSignature => CliDiagnostic::with_hint(
            "agent delegation signature is not valid for the delegating device key",
            "run 'ord agent list' and 'ord verify' to check the run's delegation",
        ),
        DelegationError::Missing => CliDiagnostic::with_hint(
            "required agent delegation record is missing",
            "run 'ord agent list' or start a new 'ord agent' session",
        ),
    }
}

fn format_proof_diagnostic(error: &ProofError) -> CliDiagnostic {
    match error {
        ProofError::IndexOutOfRange { index, size } => CliDiagnostic::with_hint(
            format!("proof entry index {index} is outside the log of size {size}"),
            "run 'ord verify' or regenerate the proof bundle with 'ord proof create'",
        ),
        ProofError::InvalidSizes { old, new } => CliDiagnostic::with_hint(
            format!("invalid proof log sizes ({old} to {new})"),
            "regenerate the proof bundle with 'ord proof create'",
        ),
        ProofError::WrongLength => CliDiagnostic::with_hint(
            "Merkle proof has an unexpected number of hashes",
            "regenerate or re-download the proof bundle and retry verification",
        ),
        ProofError::HashLength => CliDiagnostic::with_hint(
            "proof hash has an invalid length for the hash algorithm",
            "regenerate or re-download the proof bundle and retry verification",
        ),
        ProofError::RootMismatch => CliDiagnostic::with_hint(
            "proof root hash does not match the expected log root",
            "the proof bundle does not match the repository history; run 'ord verify'",
        ),
    }
}

fn format_artifact_diagnostic(error: &ArtifactError) -> CliDiagnostic {
    match error {
        ArtifactError::NoPins => CliDiagnostic::with_hint(
            "no signer key ID is pinned for artifact verification",
            "pin at least one trusted key ID and retry",
        ),
        ArtifactError::TooLarge => CliDiagnostic::with_hint(
            "signature file exceeds the 64 KiB size limit",
            "check that you passed the signature file rather than the artifact itself",
        ),
        ArtifactError::Malformed(decode) => CliDiagnostic::with_hint(
            format!("signature file is malformed: {}", format_decode_reason(decode)),
            "re-download or regenerate the signature file and retry",
        ),
        ArtifactError::KeyNotPinned { signer } => CliDiagnostic::with_hint(
            format!(
                "artifact signer key {} is not pinned as trusted",
                hex::encode(signer.as_bytes())
            ),
            "verify the signer key ID out of band and pin it before retrying",
        ),
        ArtifactError::ProfileMismatch { expected, found } => CliDiagnostic::with_hint(
            format!(
                "signature profile mismatch: expected '{}' profile, found '{}'",
                profile_label(*expected),
                profile_label(*found)
            ),
            "verify using the matching cryptographic profile",
        ),
        ArtifactError::UnsupportedInThisBuild { alg } => CliDiagnostic::with_hint(
            format!(
                "signature algorithm '{}' is not supported in this build",
                escape_truncated(alg.id())
            ),
            "use a default build of 'ord' that supports this signature algorithm",
        ),
        ArtifactError::BadSignature(_) => CliDiagnostic::with_hint(
            "artifact signature verification failed",
            "confirm the artifact and signature file match and were not modified",
        ),
        ArtifactError::LengthMismatch {
            statement,
            artifact,
        } => CliDiagnostic::with_hint(
            format!(
                "artifact size mismatch: signature expects {statement} bytes, file has {artifact} bytes"
            ),
            "confirm you are verifying the exact file that was signed",
        ),
        ArtifactError::DigestMismatch => CliDiagnostic::with_hint(
            "artifact digest does not match the signed statement",
            "confirm the file was not modified or truncated since it was signed",
        ),
        ArtifactError::NameMismatch => CliDiagnostic::with_hint(
            "artifact name does not match the signed statement",
            "check the expected artifact name and retry",
        ),
        ArtifactError::RepoMismatch => CliDiagnostic::with_hint(
            "source repository does not match the signed statement",
            "check the expected repository identifier and retry",
        ),
        ArtifactError::RevisionMismatch => CliDiagnostic::with_hint(
            "source revision does not match the signed statement",
            "check the expected revision and retry",
        ),
        ArtifactError::TagMismatch => CliDiagnostic::with_hint(
            "release tag does not match the signed statement",
            "check the expected tag and retry",
        ),
        ArtifactError::RunMismatch => CliDiagnostic::with_hint(
            "CI run does not match the signed statement",
            "check the expected run identifier and retry",
        ),
        ArtifactError::DigestNotPinned => CliDiagnostic::with_hint(
            "artifact digest does not match the pinned digest",
            "verify the pinned digest value and confirm the artifact file",
        ),
        ArtifactError::Io(source) => CliDiagnostic::with_hint(
            format!(
                "could not read artifact or signature file: {}",
                format_io_summary(source)
            ),
            io_recovery_hint(source),
        ),
    }
}

fn profile_label(profile: Profile) -> &'static str {
    match profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    }
}

fn key_state_label(state: KeyState) -> &'static str {
    match state {
        KeyState::Valid => "valid",
        KeyState::NotYetAdded => "not yet registered",
        KeyState::Revoked => "revoked",
        KeyState::Expired => "expired",
    }
}

fn no_location_hint() -> &'static str {
    #[cfg(windows)]
    {
        "set ORD_KEY_DIR to a private directory (for example: $env:ORD_KEY_DIR = 'C:\\path\\to\\keys') or ensure LOCALAPPDATA is set"
    }
    #[cfg(not(windows))]
    {
        "set ORD_KEY_DIR to a private directory (for example: export ORD_KEY_DIR=/path/to/keys) or ensure HOME or XDG_DATA_HOME is set"
    }
}

fn escape_path(path: &Path) -> String {
    escape(path.as_os_str().as_encoded_bytes())
}

fn escape_truncated(bytes: &[u8]) -> String {
    let shown = bytes.get(..SHOW_LIMIT).unwrap_or(bytes);
    let mut out = escape(shown);
    if bytes.len() > SHOW_LIMIT {
        out.push_str("...");
    }
    out
}

fn containing_dir(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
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

fn untrusted_signer_hint(key_ids: &[String]) -> String {
    match key_ids.first() {
        Some(first) if key_ids.len() == 1 => {
            format!("verify the key ID out of band, then run 'ord key trust {first}'")
        }
        _ => {
            "verify each key ID out of band, then trust it with 'ord key trust <key-id>'".to_owned()
        }
    }
}

fn format_agent_scope_summary(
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
    format!("path(s) out of delegation scope: {rejected} ({details})")
}

fn format_agent_scope_hint(paths: &[String]) -> String {
    match paths.first() {
        Some(first) if paths.len() == 1 => format!("run 'ord restore {first}'"),
        Some(first) => format!("run 'ord restore {first}' (or restore each out-of-scope path)"),
        None => "run 'ord restore <path>'".to_owned(),
    }
}

fn format_io_summary(source: &std::io::Error) -> String {
    escape_controls(&source.to_string())
}

fn io_recovery_hint(source: &std::io::Error) -> &'static str {
    match source.kind() {
        ErrorKind::NotFound => "check that the file or directory exists and retry",
        ErrorKind::PermissionDenied => "check file and directory permissions and retry",
        ErrorKind::AlreadyExists => "remove or rename the existing path and retry",
        ErrorKind::IsADirectory => "pass a file path instead of a directory and retry",
        ErrorKind::NotADirectory => "check the parent directory path and retry",
        ErrorKind::ReadOnlyFilesystem => {
            "run on a writable filesystem or adjust mount permissions and retry"
        }
        ErrorKind::InvalidInput | ErrorKind::InvalidData => {
            "check the path or file contents and retry"
        }
        _ => "check filesystem permissions, available disk space, and path validity, then retry",
    }
}

#[cfg(test)]
mod tests;
