//! `ord agent [--name N] [--hours H] -- CMD...` and closing dead runs
//! (Requirement 13).
//!
//! The wrapper delegates to an Agent_Key that exists only in memory, passes it
//! to the child in `ORD_AGENT_KEY`, and records the run's start and end under
//! that key. A run whose wrapper died is closed by the next writing command
//! that can use an existing Device_Key as a Device-signed run closed Operation;
//! agent-mode commands otherwise fail closed rather than creating or using a
//! substitute device identity or attributing the dead run's files to the wrong
//! run inside a scoped environment.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Child;

use clap::{Args, Subcommand, ValueEnum};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyId, SecretKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, View};
use pqvcs_kernel::object::{check_object, Blob, FileManifest, ObjectKind};
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, LocalOperationRecord, SignedRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
#[cfg(test)]
use pqvcs_keystore::KeyStore;

mod args;
mod close;
mod metadata;
mod policy;
pub use args::AgentArgs;
#[cfg(test)]
use close::end_run;
use close::{
    agent_close, delegation_expired, end_unlaunched_run, finalize_after_child_exit,
    resolve_child_exit_after_end,
};
pub(crate) use close::{close_dead_runs_verified, AgentCloseArgs};
use metadata::{
    exit_code_for_metadata, format_list_summary, format_run_status_label, read_run_metadata,
    write_metadata_json, write_metadata_lines, write_run_metadata, RunMetadata,
};
pub(crate) use policy::AgentPolicyArgs;
use policy::{agent_policy, check_args, resolve_agent_policy};
pub(crate) use pqvcs_cli_engine::commands::agent_scope as scope;
use scope::{
    build_delegation_patterns, delegation_scope_patterns, write_scope_json, write_scope_lines,
};

use super::file_diff::DEFAULT_CONTEXT_LINES;
use super::save::paths_for_repo;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{corrupt, write_warning};
use crate::json::{self, JsonObject, JsonSink};
use crate::keys::{
    device_signer_verified, ensure_key_store_outside_repo, publish_delegation, Signer,
    VerifiedKeyStore, AGENT_KEY_VAR, AGENT_RUN_VAR,
};
use crate::ops::{record, IndexedOp, OpIndex};
use crate::prefs::LayeredPreferences;
use crate::repo::{flush_dir, LockMode, Repo};
use crate::wc;
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::{TreeCache, TreeDiffEntry};

/// Lifecycle status of an agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RunStatus {
    /// The run is open in the log and its active lock is currently held.
    Active,
    /// The run ended normally with a `run end` operation.
    Ended,
    /// The run was closed as dead by a later writing command.
    Closed,
    /// The run is open in the log, but its active lock is not held.
    Dead,
}

impl RunStatus {
    /// The stable lowercase status name used in text and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Ended => "ended",
            Self::Closed => "closed",
            Self::Dead => "dead",
        }
    }
}

/// Subcommands of `ord agent`.
#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// List recorded agent runs.
    List(AgentListArgs),
    /// Show metadata and changed files for one agent run.
    Show(AgentShowArgs),
    /// Show unified diffs or file stats for one agent run.
    Diff(AgentDiffArgs),
    /// Show the resolved effective agent guardrails and their source layers.
    Policy(AgentPolicyArgs),
    /// Explicitly close one or all dead agent runs.
    Close(AgentCloseArgs),
}

/// Arguments of `ord agent list`.
#[derive(Debug, Args)]
pub struct AgentListArgs {
    /// Show at most this many agent runs.
    #[arg(short = 'n', value_name = "N")]
    pub count: Option<u64>,
    /// Filter by run status.
    #[arg(long, value_enum)]
    pub status: Option<RunStatus>,
    /// Show only runs that exited with a non-zero exit code.
    #[arg(long)]
    pub failed: bool,
}

/// Arguments of `ord agent show`.
#[derive(Debug, Args)]
pub struct AgentShowArgs {
    /// The agent run to inspect (a Run_ID hex prefix).
    #[arg(value_name = "PREFIX")]
    pub run: String,
    /// Include per-file change kinds and line counts.
    #[arg(long)]
    pub stat: bool,
    /// Include unified patch diffs for changed files.
    #[arg(long)]
    pub patch: bool,
}

/// Arguments of `ord agent diff`.
#[derive(Debug, Args)]
pub struct AgentDiffArgs {
    /// The agent run to inspect (a Run_ID hex prefix).
    #[arg(value_name = "PREFIX")]
    pub run: String,
    /// Show per-file change kinds and line counts instead of unified hunks.
    #[arg(long)]
    pub stat: bool,
    /// Limit diff output to these file or directory paths.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Runs a command under its own key (Requirement 13.1), or dispatches to
/// agent run subcommands (`list` / `show` / `diff` / `policy` / `close`). The
/// child's exit status becomes this process's exit status; a signal is status 1
/// (Requirement 13.8).
pub fn agent(args: &AgentArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(subcommand) = &args.subcommand {
        return match subcommand {
            AgentCommand::List(list_args) => agent_list(list_args, ctx),
            AgentCommand::Show(show_args) => agent_show(show_args, ctx),
            AgentCommand::Diff(diff_args) => agent_diff(diff_args, ctx),
            AgentCommand::Policy(policy_args) => agent_policy(policy_args, ctx),
            AgentCommand::Close(close_args) => agent_close(close_args, ctx),
        };
    }
    let status = run_agent(args, ctx, true)?;
    if status == 0 {
        Ok(())
    } else {
        // Every key-holding value and the active lock were dropped when
        // `run_agent` returned. Exit directly so the exact child status is
        // preserved; `main` would otherwise map every error to 1.
        std::process::exit(status)
    }
}

/// Runs `ord agent` in-process, spawning the real child command and returning
/// its exit status without installing process-global signal handlers or calling
/// [`std::process::exit`].
pub fn run_agent_in_process(args: &AgentArgs, ctx: &RunContext) -> Result<i32, CliError> {
    run_agent(args, ctx, false)
}

/// The implementation, returning the child's exit status.
fn run_agent(
    args: &AgentArgs,
    ctx: &RunContext,
    install_signal_guard: bool,
) -> Result<i32, CliError> {
    let _git_guard = ctx.scope_git_executable();
    check_args(args)?;
    if ctx.in_agent_run() {
        return Err(CliError::BadAgentArgs(
            "ord agent cannot start inside an agent run",
        ));
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    let layered = LayeredPreferences::load(Some(repo.dir()))?;
    let policy = resolve_agent_policy(
        &layered,
        args.profile.as_deref(),
        args.name.as_deref(),
        args.hours,
        &args.scope,
        &args.deny_path,
        args.no_default_deny,
    )?;
    let (program, operands) = args
        .command
        .split_first()
        .ok_or(CliError::BadAgentArgs("the command is empty"))?;
    let resolved = crate::executable::resolve_executable_or_error(program, ctx.child_dir())
        .map_err(|e| CliError::io(Path::new(program), e))?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let verified_key_store = ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let mut stderr = ctx.stderr_writer();
    let device = device_signer_verified(&repo, &verified_key_store, &mut stderr)?;
    let Signer::Device(device_key) = &device else {
        return Err(KernelError::InvalidParams("device_signer returned an agent").into());
    };

    // Step 1 of the design: the automatic Device_Key Snapshot. Recovery work
    // is invoked whenever its state is present; when there is none, skipping
    // those two no-op calls keeps the required order and result.
    prepare_start(&repo, &mut idx, &device, &verified_key_store)?;

    // Step 2: the Agent_Key exists in memory only. `secret` is exportable so
    // it can be passed to the child; both it and the text are zeroizing types.
    let profile = repo.config().profile;
    let (agent_key, secret) = pqvcs_kernel::crypto::KeyPair::generate_exportable(profile)?;
    let run = ChangeId::random()?.0;

    // Step 3: the Delegation, its durable file, and the run's active lock.
    let now = SystemClock.now();
    let milliseconds_per_hour = 3_600_000u64;
    let length = policy
        .hours
        .checked_mul(milliseconds_per_hour)
        .ok_or(CliError::BadAgentArgs("the delegation length overflows"))?;
    let expiry = now
        .checked_add(length)
        .ok_or(CliError::BadAgentArgs("the delegation expiry overflows"))?;
    let mut workload = b"local:".to_vec();
    workload.extend_from_slice(policy.name.as_bytes());
    let deny_paths = policy.deny_paths();
    let patterns = build_delegation_patterns(&policy.scope, &deny_paths)?;
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: agent_key.public().clone(),
        workload,
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns,
            actions: vec![ActionType::Land],
        }],
        not_before: now,
        expiry,
    };
    let signed = SignedRecord::sign(&delegation, device_key, profile)?;
    publish_delegation(&repo, &run, &signed, device_key.public())?;
    let active = create_locked_active(&repo, &run)?;
    let mut run_metadata = RunMetadata {
        description: args.message.clone(),
        command: Some(
            args.command
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
        ),
        exit_code: None,
    };
    write_run_metadata(&repo, &run, &run_metadata)?;

    // Step 4: the start Operation, signed by the Agent_Key.
    let agent = Signer::Agent {
        key: agent_key,
        delegation_id: signed.entry_id(repo.config().hash),
        delegation: signed,
        run,
    };
    let view = current_view(&repo, &idx)?;
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )?;

    // Step 5. The repository lock is held through the spawn attempt, so a
    // command that never started can end its run before any other writer
    // sees it open, and is dropped while the child runs; `active` and the
    // Agent_Key stay held here.
    drop(device);

    // shortcut: the Agent_Key sits in the environment of every process the agent starts, readable by the same OS user; upgrade to a local signing socket if agents start sharing machines with other users.
    let mut child = match spawn_child(&resolved, operands, &run, secret, ctx.child_dir()) {
        Ok(child) => child,
        Err(launch) => {
            if SystemClock.now() < expiry {
                match end_unlaunched_run(&repo, &mut idx, &agent) {
                    Ok(()) => {}
                    Err(CliError::AgentWindow) => delegation_expired(None),
                    Err(e) => write_warning(&format!("could not end the agent run: {e}")),
                }
            } else {
                delegation_expired(None);
            }
            drop(agent);
            drop(active);
            return Err(launch);
        }
    };
    drop(idx);
    drop(repo);
    let signal_guard = if install_signal_guard {
        match crate::signal::SignalGuard::install(child.id()) {
            Ok(guard) => Some(guard),
            Err(err) => {
                write_warning(&format!("could not install signal handler: {err}"));
                None
            }
        }
    } else {
        None
    };
    let status = child
        .wait()
        .map_err(|e| CliError::io(Path::new(program), e))?;
    if let Some(guard) = &signal_guard {
        guard.clear_child();
    }

    // Step 6: reopen the repository, record child exit metadata, then take the
    // end Snapshot and record the end Operation as the Agent_Key. When the
    // Delegation expired before or during end_run, nothing more is recorded and
    // the next writing command closes the run as dead.
    let repo = ctx.open_repo(LockMode::Write)?;
    let child_exit_code = exit_code_for_metadata(status);
    let exit_status = status.code().unwrap_or(1);
    let end_result = finalize_after_child_exit(
        &repo,
        &run,
        &mut run_metadata,
        &agent,
        expiry,
        SystemClock.now(),
        child_exit_code,
    );

    // The key is dropped before the lock is released and before a nonzero
    // status or error exits the process.
    drop(agent);
    drop(active);
    drop(repo);
    drop(signal_guard);

    resolve_child_exit_after_end(
        end_result,
        child_exit_code,
        exit_status,
        args.allow_expired_exit,
    )
}

/// The writing-command preparation needed at `ord agent` start. Pending and
/// interrupted Checkouts are recovered first when their state exists; dead
/// runs are closed; the Device_Key Snapshot comes last. Without colocation
/// or recovery state, only the last two steps are needed.
fn prepare_start(
    repo: &Repo,
    idx: &mut OpIndex,
    device: &Signer,
    key_store: &VerifiedKeyStore<'_>,
) -> Result<(), CliError> {
    if super::has_colocated_git(repo) || recovery_needed(repo)? {
        super::prepare(repo, idx, device, key_store, &[])?;
    } else {
        close_dead_runs_verified(repo, idx, key_store, device)?;
        wc::scan::snapshot(repo, idx, device)?;
    }
    Ok(())
}

/// Whether a Pending_Path or an interrupted Checkout exists. The check is a
/// no-op test only: the real recovery stays in `wc::checkout` and is reached
/// through `commands::prepare`.
fn recovery_needed(repo: &Repo) -> Result<bool, CliError> {
    let marker = repo.workspace_dir().join("checkout-pending");
    match fs::symlink_metadata(&marker) {
        Ok(_) => return Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(CliError::io(marker.as_path(), source)),
    }
    let state = WcState::load(repo)?;
    Ok(state
        .records
        .values()
        .any(|r| matches!(r.state, PathState::Pending { .. })))
}

/// Creates `.ord/runs/<Run_ID hex>/active` and holds its exclusive lock in
/// the returned open file (Requirement 13.9).
fn create_locked_active(repo: &Repo, run: &[u8; 16]) -> Result<File, CliError> {
    let path = repo
        .dir()
        .join("runs")
        .join(hex::encode(run))
        .join("active");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| CliError::io(path.as_path(), e));
    let file = file?;
    let ready = file.sync_all().and_then(|()| flush_dir_for_file(&path));
    if let Err(source) = ready {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(CliError::io(path.as_path(), source));
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => {
            drop(file);
            let _ = fs::remove_file(&path);
            Err(CliError::io(
                &path,
                io::Error::new(io::ErrorKind::WouldBlock, "the run active lock is held"),
            ))
        }
        Err(TryLockError::Error(source)) => {
            drop(file);
            let _ = fs::remove_file(&path);
            Err(CliError::io(path.as_path(), source))
        }
    }
}

/// Flushes the parent directory of a file just created in it.
fn flush_dir_for_file(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(dir) => flush_dir_io(dir),
        None => Ok(()),
    }
}

/// `flush_dir` as an `io::Result`, for use inside standard I/O operations.
fn flush_dir_io(dir: &Path) -> io::Result<()> {
    flush_dir(dir).map_err(|e| match e {
        CliError::Io { source, .. } => source,
        other => io::Error::other(other.to_string()),
    })
}

/// Spawns the child with the run's two environment variables. `secret`, its
/// text and the `Command` copy all drop when this function returns, whether
/// the spawn succeeds or fails; the child's own environment is the only copy
/// that remains (Requirement 13.5).
fn spawn_child(
    program: impl AsRef<OsStr>,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    child_dir: Option<&Path>,
) -> Result<Child, CliError> {
    let program = program.as_ref();
    let secret_text = secret.to_text()?;
    crate::executable::command_for(program, child_dir)
        .args(operands)
        .env(AGENT_RUN_VAR, hex::encode(run))
        .env(AGENT_KEY_VAR, secret_text.as_str())
        .spawn()
        .map_err(|e| CliError::io(Path::new(program), e))
}

/// The current View object named by the index.
fn current_view(repo: &Repo, idx: &OpIndex) -> Result<View, CliError> {
    let id = idx.current_view().ok_or(KernelError::InvalidParams(
        "the repository has no init operation",
    ))?;
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

/// Maximum file size (in bytes) for computing line-level diffstats in `agent show`.
const MAX_DIFFSTAT_BYTES: u64 = 1 << 20;

/// Metadata summary for one recorded agent run.
#[derive(Debug, PartialEq, Eq)]
struct RunSummary {
    run_id: String,
    workload: Option<Vec<u8>>,
    status: RunStatus,
    started_at: u64,
    ended_at: Option<u64>,
    duration_secs: Option<u64>,
    start_op: ObjectId,
    end_op: Option<ObjectId>,
    operations: u64,
    undone: bool,
    description: Option<String>,
    command: Option<Vec<String>>,
    exit_code: Option<i32>,
}

/// Net file-level action for a path touched during an agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileAction {
    Added,
    Modified,
    Deleted,
}

impl FileAction {
    fn code(self) -> &'static str {
        match self {
            Self::Added => "A",
            Self::Modified => "M",
            Self::Deleted => "D",
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }
}

/// Line diffstat classification for one changed path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffStat {
    /// Regular UTF-8 text file diffstat.
    Lines { added: u64, removed: u64 },
    /// Binary or non-UTF-8 regular file.
    Binary,
    /// Non-regular entry (symlink, directory, submodule, conflict) or oversized blob.
    Unavailable,
}

/// Aggregated per-file change summary for `ord agent show`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileChangeSummary {
    path: Vec<u8>,
    action: FileAction,
    stat: DiffStat,
}

/// One chronological operation entry in `ord agent show`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TimelineEntry {
    op_id: ObjectId,
    op_type: u64,
    time: u64,
    revision: Option<ObjectId>,
    description: Option<Vec<u8>>,
}

/// First `RUN_START` and first closing marker after start for one `run` ID.
struct RunListEntry<'a> {
    start: &'a IndexedOp,
    closing_end: Option<&'a IndexedOp>,
}

/// Single-pass index over `OpIndex::ops()` for `agent_list`.
struct RunListIndex<'a> {
    /// First `RUN_START` per `run` ID in log order (ascending `position`).
    entries: Vec<RunListEntry<'a>>,
    /// Last operation in the log for each `run` ID.
    last_op_by_run: HashMap<&'a [u8], &'a IndexedOp>,
    /// All `run` IDs that have a `RUN_END` operation anywhere in the log.
    ended_runs: HashSet<&'a [u8]>,
    /// All `start.op_id` targets named by a `RUN_CLOSED` operation anywhere in the log.
    closed_starts: HashSet<&'a ObjectId>,
    /// All `start.op_id` targets named by an active (non-undone) `UNDO_RUN` operation.
    undone_starts: HashSet<&'a ObjectId>,
    /// Ascending operation positions for each signer.
    ops_by_signer: HashMap<&'a KeyId, Vec<usize>>,
    /// Ascending positions of `RUN_CLOSED` operations after their target `RUN_START`
    /// whose signer differs from `start.signer` (to avoid double-counting).
    extra_closed_ops_by_start: HashMap<&'a ObjectId, Vec<usize>>,
}

impl<'a> RunListIndex<'a> {
    fn build(idx: &'a OpIndex) -> Self {
        let mut entries: Vec<RunListEntry<'a>> = Vec::new();
        let mut run_index_by_run: HashMap<&'a [u8], usize> = HashMap::new();
        let mut run_index_by_start_op: HashMap<&'a ObjectId, usize> = HashMap::new();
        let mut last_op_by_run: HashMap<&'a [u8], &'a IndexedOp> = HashMap::new();
        let mut ended_runs: HashSet<&'a [u8]> = HashSet::new();
        let mut closed_starts: HashSet<&'a ObjectId> = HashSet::new();
        let mut undone_starts: HashSet<&'a ObjectId> = HashSet::new();
        let mut ops_by_signer: HashMap<&'a KeyId, Vec<usize>> = HashMap::new();
        let mut extra_closed_ops_by_start: HashMap<&'a ObjectId, Vec<usize>> = HashMap::new();

        for op in idx.ops() {
            ops_by_signer
                .entry(&op.signer)
                .or_default()
                .push(op.position);

            if let Some(run) = op.run.as_deref() {
                last_op_by_run.insert(run, op);
            }

            match op.op_type {
                op_type::RUN_START => {
                    let Some(run) = op.run.as_deref() else {
                        continue;
                    };
                    if !run_index_by_run.contains_key(run) {
                        let entry_idx = entries.len();
                        entries.push(RunListEntry {
                            start: op,
                            closing_end: None,
                        });
                        run_index_by_run.insert(run, entry_idx);
                        run_index_by_start_op.insert(&op.op_id, entry_idx);
                    }
                }
                op_type::RUN_END => {
                    if let Some(run) = op.run.as_deref() {
                        ended_runs.insert(run);
                        if let Some(entry) = run_index_by_run
                            .get(run)
                            .and_then(|&entry_idx| entries.get_mut(entry_idx))
                            && entry.closing_end.is_none()
                        {
                            entry.closing_end = Some(op);
                        }
                    }
                }
                op_type::RUN_CLOSED => {
                    if let Some(target) = op.second_input.as_ref() {
                        closed_starts.insert(target);
                        if let Some(entry) = run_index_by_start_op
                            .get(target)
                            .and_then(|&entry_idx| entries.get_mut(entry_idx))
                        {
                            if entry.closing_end.is_none() {
                                entry.closing_end = Some(op);
                            }
                            if op.signer != entry.start.signer {
                                extra_closed_ops_by_start
                                    .entry(target)
                                    .or_default()
                                    .push(op.position);
                            }
                        }
                    }
                }
                op_type::UNDO_RUN if !op.undone => {
                    if let Some(target) = op.second_input.as_ref() {
                        undone_starts.insert(target);
                    }
                }
                _ => {}
            }
        }

        Self {
            entries,
            last_op_by_run,
            ended_runs,
            closed_starts,
            undone_starts,
            ops_by_signer,
            extra_closed_ops_by_start,
        }
    }

    fn iter_newest_first(&self) -> impl Iterator<Item = &RunListEntry<'a>> {
        self.entries.iter().rev()
    }

    fn end_of(&self, entry: &RunListEntry<'a>) -> &'a IndexedOp {
        entry.closing_end.unwrap_or_else(|| {
            entry
                .start
                .run
                .as_deref()
                .and_then(|run| self.last_op_by_run.get(run).copied())
                .unwrap_or(entry.start)
        })
    }

    fn is_open(&self, start: &IndexedOp) -> bool {
        let Some(run) = start.run.as_deref() else {
            return false;
        };
        !self.ended_runs.contains(run) && !self.closed_starts.contains(&start.op_id)
    }

    fn is_undone(&self, start: &IndexedOp) -> bool {
        self.undone_starts.contains(&start.op_id)
    }

    fn operation_count(&self, start: &IndexedOp, end: &IndexedOp) -> u64 {
        let by_signer = self
            .ops_by_signer
            .get(&start.signer)
            .map_or(0, |positions| {
                count_in_range(positions, start.position, end.position)
            });
        let extra_closed = self
            .extra_closed_ops_by_start
            .get(&start.op_id)
            .map_or(0, |positions| {
                count_in_range(positions, start.position, end.position)
            });
        u64::try_from(by_signer.saturating_add(extra_closed)).unwrap_or(u64::MAX)
    }
}

fn count_in_range(positions: &[usize], start: usize, end: usize) -> usize {
    let lo = positions.partition_point(|&pos| pos < start);
    positions
        .get(lo..)
        .map_or(0, |tail| tail.partition_point(|&pos| pos <= end))
}

/// Formats an elapsed duration in whole seconds as `12s`, `3m 45s`, `1h 02m`,
/// or `-` for open runs.
fn format_duration(secs: Option<u64>) -> String {
    let Some(s) = secs else {
        return "-".to_owned();
    };
    if s < 60 {
        return format!("{s}s");
    }
    if s < 3_600 {
        let mins = s.checked_div(60).unwrap_or(0);
        let rem_secs = s.checked_rem(60).unwrap_or(0);
        return format!("{mins}m {rem_secs:02}s");
    }
    let hours = s.checked_div(3_600).unwrap_or(0);
    let mins = s
        .checked_rem(3_600)
        .unwrap_or(0)
        .checked_div(60)
        .unwrap_or(0);
    format!("{hours}h {mins:02}m")
}

/// Lists recorded agent runs under a shared read lock without mutating state.
fn agent_list(args: &AgentListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;

    let run_index = RunListIndex::build(&idx);

    let limit = args
        .count
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let mut runs = Vec::new();
    for entry in run_index.iter_newest_first() {
        if runs.len() >= limit {
            break;
        }
        let end = run_index.end_of(entry);
        let is_open = run_index.is_open(entry.start);
        let operations = run_index.operation_count(entry.start, end);
        let undone = run_index.is_undone(entry.start);
        let summary = summarize_run_with_precomputed(
            &repo,
            &idx,
            entry.start,
            end,
            is_open,
            operations,
            undone,
        )?;
        if args.status.is_some_and(|want| summary.status != want) {
            continue;
        }
        if args.failed && !summary.exit_code.is_some_and(|code| code != 0) {
            continue;
        }
        runs.push(summary);
    }

    if ctx.is_json() {
        return json::print_success_stream(ctx, "agent list", |w| {
            w.object(|obj| {
                obj.field_array("runs", |arr| {
                    for summary in &runs {
                        arr.object(|item| write_run_summary_fields(item, summary));
                    }
                });
            });
        });
    }

    if runs.is_empty() {
        return super::log::print_paged("", ctx);
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();
    let run_unique = crate::term::shortest_unique_prefixes(
        runs.iter().map(|r| r.run_id.as_str()),
        crate::term::MIN_UNIQUE_PREFIX,
    );
    let run_w = super::log::RUN_PREFIX.max("RUN".len());
    let status_labels: Vec<String> = runs
        .iter()
        .map(|run| format_run_status_label(run.status, run.exit_code))
        .collect();
    let status_w = status_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(6)
        .max("STATUS".len());
    let started_strings: Vec<String> = runs
        .iter()
        .map(|run| crate::term::format_timestamp(run.started_at, presentation.time, now_ms))
        .collect();
    let ended_strings: Vec<String> = runs
        .iter()
        .map(|run| {
            run.ended_at.map_or_else(
                || "-".to_owned(),
                |t| crate::term::format_timestamp(t, presentation.time, now_ms),
            )
        })
        .collect();
    let started_w = started_strings
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max("STARTED".len());
    let ended_w = ended_strings
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max(20);
    let duration_strings: Vec<String> = runs
        .iter()
        .map(|run| format_duration(run.duration_secs))
        .collect();
    let duration_w = duration_strings
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max("DURATION".len());
    let ops_strings: Vec<String> = runs
        .iter()
        .map(|run| {
            let ops_word = if run.operations == 1 { "op" } else { "ops" };
            format!("{} {ops_word}", run.operations)
        })
        .collect();
    let ops_w = ops_strings
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max("OPS".len());
    let workload_plain: Vec<String> = runs
        .iter()
        .map(|run| {
            run.workload
                .as_deref()
                .map_or_else(|| "(workload unknown)".to_owned(), escape)
        })
        .collect();
    let workload_w = workload_plain
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max("WORKLOAD".len());

    let mut out = String::new();
    let header_line = format!(
        "{:<run_w$}  {:<status_w$}  {:<started_w$}  {:<ended_w$}  {:<duration_w$}  {:<ops_w$}  {:<workload_w$}  SUMMARY",
        "RUN", "STATUS", "STARTED", "ENDED", "DURATION", "OPS", "WORKLOAD",
    );
    let _ = writeln!(out, "{}", style.header(&header_line));

    for (
        (((((run, status_plain), started_plain), ended_plain), duration_plain), ops_plain),
        workload_text,
    ) in runs
        .iter()
        .zip(&status_labels)
        .zip(&started_strings)
        .zip(&ended_strings)
        .zip(&duration_strings)
        .zip(&ops_strings)
        .zip(&workload_plain)
    {
        let displayed = super::log::prefix(&run.run_id, super::log::RUN_PREFIX);
        let unique_len = run_unique
            .get(&run.run_id)
            .copied()
            .unwrap_or(crate::term::MIN_UNIQUE_PREFIX);
        let prefix_styled =
            style.format_unique_prefix(displayed, unique_len, crate::term::Style::change_id_unique);
        let status_padded = format!("{status_plain:<status_w$}");
        let status_styled = style_run_status(run.status, run.exit_code, &status_padded, style);
        let started_padded = format!("{started_plain:<started_w$}");
        let started_styled = style.timestamp(&started_padded);
        let ended_padded = format!("{ended_plain:<ended_w$}");
        let ended_styled = if run.ended_at.is_some() {
            style.timestamp(&ended_padded)
        } else {
            style.dim(&ended_padded)
        };
        let duration_padded = format!("{duration_plain:<duration_w$}");
        let duration_styled = style.dim(&duration_padded);
        let ops_padded = format!("{ops_plain:<ops_w$}");
        let undone = if run.undone {
            format!("  {}", style.warning("[undone]"))
        } else {
            String::new()
        };
        let summary_suffix =
            match format_list_summary(run.description.as_deref(), run.command.as_deref()) {
                Some((text, true)) => format!("  {}", style.dim(&text)),
                Some((text, false)) => format!("  {text}"),
                None => String::new(),
            };
        let has_trailing = !undone.is_empty() || !summary_suffix.is_empty();
        let workload_cell = if has_trailing {
            format!("{workload_text:<workload_w$}")
        } else {
            workload_text.clone()
        };
        let workload_styled = if run.workload.is_some() {
            workload_cell
        } else {
            style.dim(&workload_cell)
        };
        let _ = writeln!(
            out,
            "{prefix_styled}  {status_styled}  {started_styled}  {ended_styled}  {duration_styled}  {ops_padded}  {workload_styled}{undone}{summary_suffix}",
        );
    }
    super::log::print_paged(&out, ctx)
}

fn style_run_status(
    status: RunStatus,
    exit_code: Option<i32>,
    text: &str,
    style: crate::term::Style,
) -> String {
    match status {
        RunStatus::Active => style.branch_badge(text),
        RunStatus::Ended if exit_code.is_some_and(|code| code != 0) => style.conflict(text),
        RunStatus::Ended => style.ok(text),
        RunStatus::Closed => style.warning(text),
        RunStatus::Dead => style.conflict(text),
    }
}

/// Shows metadata, changed files with diffstats, and operation timeline for one
/// agent run under a shared read lock.
fn agent_show(args: &AgentShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;

    let start = resolve_run(&idx, &args.run)?;
    let end = run_end(&idx, start);
    let summary = summarize_run(&repo, &idx, start, end)?;
    let changes = changed_summary_by_run(&repo, &idx, start, end)?;
    let timeline = run_timeline(&repo, &idx, start, end)?;
    let diffs = if args.stat || args.patch {
        let mut tree_cache = TreeCache::new(repo.store());
        let changed = changed_by_run_with_cache(repo.store(), &idx, start, end, &mut tree_cache)?;
        Some(compute_run_diffs(
            repo.store(),
            start,
            end,
            &changed,
            &mut tree_cache,
            args.patch,
        )?)
    } else {
        None
    };
    let start_record = decode_record(&idx, start.position)?;
    let scope_patterns = start
        .run
        .as_deref()
        .zip(start_record.delegation.as_deref())
        .and_then(|(run, named)| super::log::read_delegation_record(&repo, run, named))
        .map(|record| delegation_scope_patterns(&record, &repo.config().repository));

    if ctx.is_json() {
        return json::print_success_stream(ctx, "agent show", |w| {
            w.object(|obj| {
                write_run_summary_fields(obj, &summary);
                write_scope_json(obj, scope_patterns.as_ref());
                obj.field_array("changed_paths", |arr| {
                    for change in &changes {
                        let path = crate::display::escape_cow(&change.path);
                        arr.str(&path);
                    }
                });
                obj.field_array("changes", |arr| {
                    for change in &changes {
                        let path = crate::display::escape_cow(&change.path);
                        let (added_lines, removed_lines, binary) = match change.stat {
                            DiffStat::Lines { added, removed } => {
                                (Some(added), Some(removed), false)
                            }
                            DiffStat::Binary => (None, None, true),
                            DiffStat::Unavailable => (None, None, false),
                        };
                        arr.object(|item| {
                            item.field_str("path", &path);
                            item.field_str("action", change.action.as_str());
                            item.field_opt_u64("added_lines", added_lines);
                            item.field_opt_u64("removed_lines", removed_lines);
                            item.field_bool("binary", binary);
                        });
                    }
                });
                obj.field_array("timeline", |arr| {
                    for entry in &timeline {
                        let op_id = entry.op_id.render();
                        let time = super::log::format_time(entry.time);
                        let rev = entry.revision.as_ref().map(|id| id.render());
                        let desc = entry.description.as_deref().map(crate::display::escape_cow);
                        arr.object(|item| {
                            item.field_str("op_id", &op_id);
                            item.field_str("op_type", &super::log::type_name(entry.op_type));
                            item.field_str("time", &time);
                            item.field_opt_str("revision", rev.as_deref());
                            item.field_opt_str("description", desc.as_deref());
                        });
                    }
                });
                if let Some(diffs) = &diffs {
                    obj.field_array("files", |arr| write_diff_files(arr, diffs, args.patch));
                    obj.field_object("summary", |s| write_diff_summary(s, diffs));
                }
            });
        });
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();

    let mut out = String::new();
    let workload = summary
        .workload
        .as_deref()
        .map_or_else(|| style.dim("(workload unknown)"), escape);
    let _ = writeln!(
        out,
        "{}        {}",
        style.header("run:"),
        style.change_id_unique(&summary.run_id)
    );
    let _ = writeln!(out, "{}   {workload}", style.header("workload:"));
    let undone_suffix = if summary.undone {
        format!(" {}", style.warning("[undone]"))
    } else {
        String::new()
    };
    let status_label = format_run_status_label(summary.status, summary.exit_code);
    let _ = writeln!(
        out,
        "{}     {}{undone_suffix}",
        style.header("status:"),
        style_run_status(summary.status, summary.exit_code, &status_label, style)
    );
    write_metadata_lines(
        &mut out,
        summary.description.as_deref(),
        summary.command.as_deref(),
        summary.exit_code,
        style,
    );
    write_scope_lines(&mut out, scope_patterns.as_ref(), style);
    let _ = writeln!(
        out,
        "{}    {}  {}",
        style.header("started:"),
        style.timestamp(&crate::term::format_timestamp(
            summary.started_at,
            presentation.time,
            now_ms,
        )),
        style.revision_id_unique(&super::log::hex_prefix(
            summary.start_op.digest(),
            super::log::HEX_PREFIX,
        )),
    );
    if let (Some(ended_at), Some(end_op)) = (summary.ended_at, summary.end_op.as_ref()) {
        let _ = writeln!(
            out,
            "{}      {}  {}",
            style.header("ended:"),
            style.timestamp(&crate::term::format_timestamp(
                ended_at,
                presentation.time,
                now_ms,
            )),
            style.revision_id_unique(&super::log::hex_prefix(
                end_op.digest(),
                super::log::HEX_PREFIX,
            )),
        );
    }
    if summary.duration_secs.is_some() {
        let _ = writeln!(
            out,
            "{}   {}",
            style.header("duration:"),
            style.dim(&format_duration(summary.duration_secs))
        );
    }
    let _ = writeln!(
        out,
        "{} {}",
        style.header("operations:"),
        summary.operations
    );
    if changes.is_empty() {
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("changed:"),
            style.dim("(none)")
        );
    } else if args.stat {
        if let Some(diffs) = &diffs {
            let _ = writeln!(
                out,
                "{}",
                style.header(&format!("changed ({}):", diffs.len()))
            );
            render_stat_entries_styled(&mut out, diffs, "  ", style);
            render_stat_summary_styled(&mut out, diffs, style);
        }
    } else {
        let _ = writeln!(
            out,
            "{}",
            style.header(&format!("changed ({}):", changes.len()))
        );
        for change in &changes {
            let escaped = escape(&change.path);
            let code = style_file_action(change.action, style);
            match change.stat {
                DiffStat::Lines { added, removed } => {
                    let stat = format!(
                        "({}/{})",
                        style.added(&format!("+{added}")),
                        style.deleted(&format!("-{removed}"))
                    );
                    let _ = writeln!(out, "  {code}  {escaped}  {stat}");
                }
                DiffStat::Binary => {
                    let _ = writeln!(out, "  {code}  {escaped}  {}", style.dim("(binary)"));
                }
                DiffStat::Unavailable => {
                    let _ = writeln!(out, "  {code}  {escaped}");
                }
            }
        }
    }
    if args.patch
        && let Some(diffs) = &diffs
        && !diffs.is_empty()
    {
        out.push('\n');
        render_patches_styled(&mut out, diffs, style);
    }
    let _ = writeln!(
        out,
        "{}",
        style.header(&format!("timeline ({}):", timeline.len()))
    );
    for entry in &timeline {
        let time = style.timestamp(&crate::term::format_timestamp(
            entry.time,
            presentation.time,
            now_ms,
        ));
        let op_prefix = style.revision_id_unique(&super::log::hex_prefix(
            entry.op_id.digest(),
            super::log::HEX_PREFIX,
        ));
        let kind = super::log::type_name(entry.op_type);
        match (entry.revision.as_ref(), entry.description.as_deref()) {
            (Some(rev), Some(desc)) => {
                let rev_prefix = style.revision_id_unique(&super::log::hex_prefix(
                    rev.digest(),
                    super::log::HEX_PREFIX,
                ));
                let _ = writeln!(
                    out,
                    "  {time}  {op_prefix}  {kind:<10}  {rev_prefix}  {}",
                    escape(desc)
                );
            }
            (Some(rev), None) => {
                let rev_prefix = style.revision_id_unique(&super::log::hex_prefix(
                    rev.digest(),
                    super::log::HEX_PREFIX,
                ));
                let _ = writeln!(out, "  {time}  {op_prefix}  {kind:<10}  {rev_prefix}");
            }
            (None, _) => {
                let _ = writeln!(out, "  {time}  {op_prefix}  {kind}");
            }
        }
    }
    super::log::print_paged(&out, ctx)
}

mod diff;
pub(crate) use diff::filter_changed_paths;
use diff::{
    agent_diff, compute_run_diffs, render_patches_styled, render_stat_entries_styled,
    render_stat_summary_styled, write_diff_files, write_diff_summary,
};

fn style_file_action(action: FileAction, style: crate::term::Style) -> String {
    match action {
        FileAction::Added => style.added(action.code()),
        FileAction::Modified => style.modified(action.code()),
        FileAction::Deleted => style.deleted(action.code()),
    }
}

fn write_run_summary_fields<S: JsonSink>(obj: &mut JsonObject<'_, S>, summary: &RunSummary) {
    let workload = summary.workload.as_deref().map(crate::display::escape_cow);
    let ended_at = summary.ended_at.map(super::log::format_time);
    let end_op = summary.end_op.as_ref().map(ObjectId::render);
    obj.field_str("run_id", &summary.run_id);
    obj.field_opt_str("workload", workload.as_deref());
    obj.field_str("status", summary.status.as_str());
    obj.field_str("started_at", &super::log::format_time(summary.started_at));
    obj.field_opt_str("ended_at", ended_at.as_deref());
    obj.field_str("start_op", &summary.start_op.render());
    obj.field_opt_str("end_op", end_op.as_deref());
    obj.field_u64("operations", summary.operations);
    obj.field_bool("undone", summary.undone);
    obj.field_opt_u64("duration_secs", summary.duration_secs);
    write_metadata_json(
        obj,
        summary.description.as_deref(),
        summary.command.as_deref(),
        summary.exit_code,
    );
}

fn run_is_undone(idx: &OpIndex, start_op: &ObjectId) -> bool {
    idx.ops().iter().any(|op| {
        op.op_type == op_type::UNDO_RUN && !op.undone && op.second_input.as_ref() == Some(start_op)
    })
}

fn op_belongs_to_run(op: &IndexedOp, start: &IndexedOp, end: &IndexedOp) -> bool {
    op.position >= start.position
        && op.position <= end.position
        && (op.signer == start.signer
            || (op.op_type == op_type::RUN_CLOSED
                && op.second_input.as_ref() == Some(&start.op_id)))
}

fn summarize_run(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
) -> Result<RunSummary, CliError> {
    let is_open = idx.run_is_open(&start.op_id);
    let operations = u64::try_from(
        idx.ops()
            .iter()
            .filter(|op| op_belongs_to_run(op, start, end))
            .count(),
    )
    .unwrap_or(u64::MAX);
    let undone = run_is_undone(idx, &start.op_id);
    summarize_run_with_precomputed(repo, idx, start, end, is_open, operations, undone)
}

fn summarize_run_with_precomputed(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
    is_open: bool,
    operations: u64,
    undone: bool,
) -> Result<RunSummary, CliError> {
    let run = start
        .run
        .as_deref()
        .ok_or_else(|| corrupt(start.position))?;
    let status = classify_run_status_with_open(repo, start, end, is_open)?;
    let start_record = decode_record(idx, start.position)?;
    let workload = start_record
        .delegation
        .as_deref()
        .and_then(|named| super::log::read_workload(repo, run, named));
    let closed = matches!(status, RunStatus::Ended | RunStatus::Closed);
    let ended_at = if closed {
        Some(decode_record(idx, end.position)?.client_time)
    } else {
        None
    };
    let duration_secs = ended_at.map(|end_time| {
        end_time
            .saturating_sub(start_record.client_time)
            .checked_div(1_000)
            .unwrap_or(0)
    });
    let end_op = closed.then(|| end.op_id.clone());
    let metadata = read_run_metadata(repo, run);
    Ok(RunSummary {
        run_id: hex::encode(run),
        workload,
        status,
        started_at: start_record.client_time,
        ended_at,
        duration_secs,
        start_op: start.op_id.clone(),
        end_op,
        operations,
        undone,
        description: metadata.description,
        command: metadata.command,
        exit_code: metadata.exit_code,
    })
}

/// Classifies an agent run using [`OpIndex::run_is_open`] and a non-mutating
/// shared lock probe on `.ord/runs/<run>/active`.
#[cfg_attr(not(test), allow(dead_code))]
fn classify_run_status(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
) -> Result<RunStatus, CliError> {
    classify_run_status_with_open(repo, start, end, idx.run_is_open(&start.op_id))
}

fn classify_run_status_with_open(
    repo: &Repo,
    start: &IndexedOp,
    end: &IndexedOp,
    is_open: bool,
) -> Result<RunStatus, CliError> {
    if !is_open {
        return Ok(if end.op_type == op_type::RUN_END {
            RunStatus::Ended
        } else {
            RunStatus::Closed
        });
    }
    let Some(run) = start
        .run
        .as_deref()
        .and_then(|r| <[u8; 16]>::try_from(r).ok())
    else {
        return Ok(RunStatus::Dead);
    };
    let path = repo
        .dir()
        .join("runs")
        .join(hex::encode(run))
        .join("active");
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(RunStatus::Dead),
        Err(source) => return Err(CliError::io(path.as_path(), source)),
    };
    match file.try_lock_shared() {
        Ok(()) => {
            drop(file);
            Ok(RunStatus::Dead)
        }
        Err(TryLockError::WouldBlock) => Ok(RunStatus::Active),
        Err(TryLockError::Error(source)) => Err(CliError::io(path.as_path(), source)),
    }
}

fn decode_record(idx: &OpIndex, position: usize) -> Result<LocalOperationRecord, CliError> {
    idx.operation(position).map_err(|err| match err {
        KernelError::Io(source) => CliError::Kernel(KernelError::Io(source)),
        _ => corrupt(position),
    })
}

pub(crate) use crate::ops::{resolve_run, run_end};

/// Every path changed by an Operation signed with the run's Agent_Key, or by
/// the run closed Operation, between the start and end inclusive.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn changed_by_run(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    let mut tree_cache = TreeCache::new(repo.store());
    changed_by_run_with_cache(repo.store(), idx, start, end, &mut tree_cache)
}

/// Structural implementation of [`changed_by_run`] that reuses a shared
/// [`TreeCache`] across operations and callers.
pub(crate) fn changed_by_run_with_cache(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
    tree_cache: &mut TreeCache<'_>,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    let mut view_trees: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut paths = BTreeSet::new();
    for op in idx
        .ops()
        .iter()
        .filter(|op| op_belongs_to_run(op, start, end))
    {
        let input = op.input_view.as_ref().ok_or_else(|| corrupt(op.position))?;
        let before_tree = view_root_tree_cached(store, input, &mut view_trees)?;
        let after_tree = view_root_tree_cached(store, &op.output_view, &mut view_trees)?;
        tree_cache.diff_paths_into(&before_tree, &after_tree, &mut paths)?;
    }
    Ok(paths)
}

/// Aggregates net per-file actions (`A`/`M`/`D`) and line diffstats across all
/// operations belonging to an agent run.
fn changed_summary_by_run(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
) -> Result<Vec<FileChangeSummary>, CliError> {
    let store = repo.store();
    let mut tree_cache = TreeCache::new(store);
    let mut view_trees: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut aggregated: BTreeMap<Vec<u8>, TreeDiffEntry> = BTreeMap::new();

    for op in idx
        .ops()
        .iter()
        .filter(|op| op_belongs_to_run(op, start, end))
    {
        let input = op.input_view.as_ref().ok_or_else(|| corrupt(op.position))?;
        let before_tree = view_root_tree_cached(store, input, &mut view_trees)?;
        let after_tree = view_root_tree_cached(store, &op.output_view, &mut view_trees)?;
        tree_cache.diff_entries_into(&before_tree, &after_tree, &mut |path, diff| {
            aggregated
                .entry(path)
                .and_modify(|existing| {
                    existing.new = diff.new.clone();
                })
                .or_insert(diff);
        })?;
    }

    let mut summaries = Vec::with_capacity(aggregated.len());
    for (path, diff) in aggregated {
        let (action, stat) = classify_and_stat_change(store, &diff)?;
        summaries.push(FileChangeSummary { path, action, stat });
    }
    Ok(summaries)
}

fn classify_and_stat_change(
    store: &dyn ObjectStore,
    diff: &TreeDiffEntry,
) -> Result<(FileAction, DiffStat), CliError> {
    match (&diff.old, &diff.new) {
        (None, Some(new_entry)) => {
            let stat = if is_regular_file(new_entry) {
                compute_line_diffstat(store, None, Some(&new_entry.target))?
            } else {
                DiffStat::Unavailable
            };
            Ok((FileAction::Added, stat))
        }
        (Some(old_entry), None) => {
            let stat = if is_regular_file(old_entry) {
                compute_line_diffstat(store, Some(&old_entry.target), None)?
            } else {
                DiffStat::Unavailable
            };
            Ok((FileAction::Deleted, stat))
        }
        (Some(old_entry), Some(new_entry)) => {
            let stat = if is_regular_file(old_entry) && is_regular_file(new_entry) {
                compute_line_diffstat(store, Some(&old_entry.target), Some(&new_entry.target))?
            } else {
                DiffStat::Unavailable
            };
            Ok((FileAction::Modified, stat))
        }
        (None, None) => Ok((
            FileAction::Deleted,
            DiffStat::Lines {
                added: 0,
                removed: 0,
            },
        )),
    }
}

fn is_regular_file(entry: &Entry) -> bool {
    matches!(entry.kind, EntryKind::File | EntryKind::Executable)
}

fn compute_line_diffstat(
    store: &dyn ObjectStore,
    old_id: Option<&ObjectId>,
    new_id: Option<&ObjectId>,
) -> Result<DiffStat, CliError> {
    let old_bytes = match old_id {
        Some(id) => match read_blob_for_diffstat(store, id)? {
            Some(bytes) => Some(bytes),
            None => return Ok(DiffStat::Unavailable),
        },
        None => None,
    };
    let new_bytes = match new_id {
        Some(id) => match read_blob_for_diffstat(store, id)? {
            Some(bytes) => Some(bytes),
            None => return Ok(DiffStat::Unavailable),
        },
        None => None,
    };

    if old_bytes
        .as_deref()
        .is_some_and(diff::is_binary_or_non_utf8)
        || new_bytes
            .as_deref()
            .is_some_and(diff::is_binary_or_non_utf8)
    {
        return Ok(DiffStat::Binary);
    }

    let old_lines = old_bytes
        .as_deref()
        .map_or_else(Vec::new, diff::split_lines);
    let new_lines = new_bytes
        .as_deref()
        .map_or_else(Vec::new, diff::split_lines);
    let matched = if old_lines.is_empty() || new_lines.is_empty() {
        0
    } else {
        super::file_diff::match_lines(&old_lines, &new_lines).len()
    };
    let added = u64::try_from(new_lines.len().saturating_sub(matched)).unwrap_or(u64::MAX);
    let removed = u64::try_from(old_lines.len().saturating_sub(matched)).unwrap_or(u64::MAX);
    Ok(DiffStat::Lines { added, removed })
}

fn read_blob_for_diffstat(
    store: &dyn ObjectStore,
    id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    let encoded = store.get(id)?;
    match check_object(&encoded).map_err(KernelError::from)? {
        ObjectKind::Blob => {
            let blob = Blob::decode(&encoded).map_err(KernelError::from)?;
            if u64::try_from(blob.content.len()).unwrap_or(u64::MAX) > MAX_DIFFSTAT_BYTES {
                return Ok(None);
            }
            Ok(Some(blob.content))
        }
        ObjectKind::FileManifest => {
            let manifest = FileManifest::decode(&encoded).map_err(KernelError::from)?;
            if manifest.total_length > MAX_DIFFSTAT_BYTES {
                return Ok(None);
            }
            let bytes = read_file(store, id)?;
            Ok(Some(bytes))
        }
        _ => Ok(None),
    }
}

/// Collects chronological operations belonging to an agent run for `ord agent show`.
fn run_timeline(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
) -> Result<Vec<TimelineEntry>, CliError> {
    let store = repo.store();
    let mut entries = Vec::new();
    for op in idx
        .ops()
        .iter()
        .filter(|op| op_belongs_to_run(op, start, end))
    {
        let time = decode_record(idx, op.position)?.client_time;
        let revision = op.created.first().cloned();
        let description = match revision.as_ref() {
            Some(rev) => store
                .get(rev)
                .ok()
                .and_then(|bytes| Change::decode(&bytes).ok())
                .and_then(|change| {
                    if change.description.is_empty() {
                        None
                    } else {
                        Some(change.description)
                    }
                }),
            None => None,
        };
        entries.push(TimelineEntry {
            op_id: op.op_id.clone(),
            op_type: op.op_type,
            time,
            revision,
            description,
        });
    }
    Ok(entries)
}

fn view_root_tree_cached(
    store: &dyn ObjectStore,
    view_id: &ObjectId,
    cache: &mut HashMap<ObjectId, ObjectId>,
) -> Result<ObjectId, CliError> {
    if let Some(tree_id) = cache.get(view_id) {
        return Ok(tree_id.clone());
    }
    let view = View::decode(&store.get(view_id)?).map_err(KernelError::from)?;
    let change = Change::decode(&store.get(&view.working_copy)?).map_err(KernelError::from)?;
    cache.insert(view_id.clone(), change.tree.clone());
    Ok(change.tree)
}

#[cfg(test)]
mod backend_tests;
