//! Argument parsing and top-level command dispatch shared by the `ord` and
//! `ord-fault` binaries.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::error::ErrorKind;
use clap::{ArgAction, Args, Command as ClapCommand, CommandFactory, Parser, Subcommand};

mod alias;
mod color;
#[cfg(test)]
mod color_tests;
mod dispatch;
mod help;
mod in_process;
#[cfg(test)]
mod tests;

pub use in_process::{run_in_process, InProcessOutput};

use alias::expand_cli_aliases_from;
#[cfg(test)]
use alias::scan_leading_for_alias;

use crate::commands::abandon::{self, AbandonArgs};
use crate::commands::agent::{self, AgentArgs, AgentCommand};
use crate::commands::apply::{self, ApplyArgs};
use crate::commands::bisect::{self, BisectCommand};
use crate::commands::branch::{self, BranchArgs, BranchCommand};
use crate::commands::bugreport::{self, BugreportArgs};
use crate::commands::completions::{self, CompletionsArgs};
use crate::commands::config::{self, ConfigCommand, ConfigListArgs, ConfigPathArgs};
use crate::commands::describe::{self, DescribeArgs};
use crate::commands::diff::{self, DiffArgs};
use crate::commands::doctor::{self, DoctorArgs};
use crate::commands::duplicate::{self, DuplicateArgs};
use crate::commands::evolog::{self, EvologArgs};
use crate::commands::file::{self, FileAnnotateArgs, FileCommand};
use crate::commands::gc::{self, GcArgs};
use crate::commands::git::{self, CloneArgs, GitCommand, PullArgs};
use crate::commands::hosted::{self, HostedCommand};
use crate::commands::init::{self, InitArgs};
use crate::commands::key::{self, KeyCommand};
use crate::commands::log::{self, LogArgs};
use crate::commands::merge::{self, MergeArgs};
use crate::commands::op::{self, OpCommand};
use crate::commands::pr::{self, PrCommand};
use crate::commands::proof_show::{self, ProofCommand};
use crate::commands::provenance::{self, ProvenanceArgs, ProvenanceFormat};
use crate::commands::range_diff::{self, RangeDiffArgs};
use crate::commands::rebase::{self, RebaseArgs};
use crate::commands::redo::{self, RedoArgs};
use crate::commands::rehearse::{self, RehearseCommand};
use crate::commands::resolve::{self, ResolveArgs};
use crate::commands::restore::{self, RestoreArgs};
use crate::commands::save::{self, SaveArgs};
use crate::commands::shelve::{self, ShelveCommand};
use crate::commands::show::{self, ShowArgs};
use crate::commands::split::{self, SplitArgs};
use crate::commands::squash::{self, SquashArgs};
use crate::commands::stash::{self, StashArgs, StashCommand};
use crate::commands::status::{self, StatusArgs};
use crate::commands::switch::{self, SwitchArgs};
use crate::commands::tag::{self, TagCommand};
use crate::commands::undo::{self, UndoArgs};
use crate::commands::verify::VerifyArgs;
use crate::commands::version::{self, VersionArgs};
use crate::commands::who::{self, WhoArgs};
use crate::commands::workspace::{self, WorkspaceCommand};
use crate::commands::{undo_revision, undo_run, verify, OutputBuffer, RunContext};
use crate::term::{ColorChoice, Presentation, TimeChoice, Verbosity};
use crate::CliError;
use pqvcs_cli_core::helpers;

use self::help::{help_topic_text, CLI_AFTER_HELP};

/// Global options accepted before or after any `ord` subcommand.
#[derive(Debug, Default, PartialEq, Eq, Args)]
struct GlobalArgs {
    /// Run as if ord was started in <PATH> instead of the current directory.
    /// May be repeated; each path is resolved relative to the previous one.
    #[arg(
        short = 'C',
        value_name = "PATH",
        global = true,
        help_heading = "Global Options",
        action = ArgAction::Append,
        conflicts_with = "repository"
    )]
    change_dir: Vec<PathBuf>,
    /// Path to the repository to operate on without changing external path resolution.
    #[arg(
        short = 'R',
        long = "repository",
        value_name = "PATH",
        global = true,
        help_heading = "Global Options",
        conflicts_with = "change_dir"
    )]
    repository: Option<PathBuf>,
    /// When to emit ANSI color in human-readable output.
    #[arg(
        long = "color",
        value_enum,
        default_value_t = ColorChoice::Auto,
        value_name = "WHEN",
        global = true,
        help_heading = "Global Options"
    )]
    color: ColorChoice,
    /// Write output directly to standard output without spawning a pager.
    #[arg(long = "no-pager", global = true, help_heading = "Global Options")]
    no_pager: bool,
    /// Timestamp format for human-readable output (defaults to relative on interactive terminals).
    #[arg(
        long = "time",
        value_enum,
        value_name = "FORMAT",
        global = true,
        help_heading = "Global Options"
    )]
    time: Option<TimeChoice>,
    /// Write one minified JSON envelope (`ordinality.cli.v1`) instead of human prose.
    #[arg(long = "json", global = true, help_heading = "Global Options")]
    json: bool,
    /// Maximum time to wait for the repository lock (e.g. 500ms, 10s, 2m, or milliseconds).
    #[arg(
        long = "lock-timeout",
        value_name = "DURATION",
        value_parser = parse_lock_timeout,
        global = true
    )]
    lock_timeout: Option<Duration>,
    /// Suppress human-readable output on success and non-error warnings.
    #[arg(
        short = 'q',
        long = "quiet",
        global = true,
        conflicts_with = "verbose",
        help_heading = "Global Options"
    )]
    quiet: bool,
    /// Emit additional diagnostic context on standard error.
    #[arg(
        short = 'v',
        long = "verbose",
        global = true,
        conflicts_with = "quiet",
        help_heading = "Global Options"
    )]
    verbose: bool,
}

fn parse_lock_timeout(raw: &str) -> Result<Duration, String> {
    if raw.is_empty() {
        return Err("lock timeout cannot be empty".to_owned());
    }
    if let Some(ms_str) = raw.strip_suffix("ms") {
        let ms = parse_unsigned_digits(ms_str, raw)?;
        return Ok(Duration::from_millis(ms));
    }
    if let Some(sec_str) = raw.strip_suffix('s') {
        let secs = parse_unsigned_digits(sec_str, raw)?;
        return Ok(Duration::from_secs(secs));
    }
    if let Some(min_str) = raw.strip_suffix('m') {
        let mins = parse_unsigned_digits(min_str, raw)?;
        let secs = mins
            .checked_mul(60)
            .ok_or_else(|| format!("lock timeout '{raw}' is too large"))?;
        return Ok(Duration::from_secs(secs));
    }
    let ms = parse_unsigned_digits(raw, raw)?;
    Ok(Duration::from_millis(ms))
}

fn parse_unsigned_digits(digits: &str, raw: &str) -> Result<u64, String> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid lock timeout '{raw}': expected milliseconds or a duration like 500ms, 10s, or 2m"
        ));
    }
    digits
        .parse::<u64>()
        .map_err(|_| format!("lock timeout '{raw}' is too large"))
}

/// Local-first signed, undoable version control with Git colocation,
/// coding-agent attribution, and offline proof verification.
///
/// Early developer preview: runs locally with no remote server or daemon,
/// contacting the network only for `ord git fetch`, `ord git push`, and
/// `ord rehearse --github`. Every change is recorded as a signed operation,
/// and `ord undo` takes it back.
#[derive(Debug, Parser)]
#[command(
    name = "ord",
    version = version::CLAP_VERSION,
    arg_required_else_help = true,
    after_help = CLI_AFTER_HELP
)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a repository in the current or target directory.
    Init(InitArgs),
    /// Clone a Git repository and initialize Ordinality colocation in one step.
    Clone(CloneArgs),
    /// Fetch from a Git remote and integrate upstream commits into the active branch.
    Pull(PullArgs),
    /// Show what changed in the working copy.
    Status(StatusArgs),
    /// Show line-level changes in the working copy or between revisions.
    Diff(DiffArgs),
    /// Show revision metadata, signer provenance, and diff output.
    Show(ShowArgs),
    /// Compare two revision ranges or a revision against its predecessor using Change_IDs.
    #[command(name = "range-diff")]
    RangeDiff(RangeDiffArgs),
    /// Describe the current change and start a new one.
    Save(SaveArgs),
    /// List, create, move, or delete named branches.
    #[command(visible_alias = "bookmark")]
    Branch(BranchArgs),
    /// Switch the working copy onto a branch or revision.
    #[command(visible_alias = "checkout")]
    Switch(SwitchArgs),
    /// Stash, list, pop, or drop uncommitted working-copy edits.
    Stash(StashArgs),
    /// Update the description of a revision.
    Describe(DescribeArgs),
    /// Fold changes from one revision into another.
    Squash(SquashArgs),
    /// Partition a revision into two sequential revisions by path.
    Split(SplitArgs),
    /// Remove revisions from the active history and reparent their children.
    Abandon(AbandonArgs),
    /// Rebase revisions onto a new destination, preserving conflicts.
    Rebase(RebaseArgs),
    /// Merge two or more revisions into a multi-parent change.
    Merge(MergeArgs),
    /// Copy revisions with new Change_IDs, optionally onto a new destination.
    Duplicate(DuplicateArgs),
    /// Inspect and resolve working-copy conflicts.
    Resolve(ResolveArgs),
    /// Take files back from another revision.
    Restore(RestoreArgs),
    /// Park and reapply uncommitted working-copy edits as named local shelves.
    #[command(subcommand)]
    Shelve(ShelveCommand),
    /// Apply unified diff patches to the working copy.
    Apply(ApplyArgs),
    /// Take back the last step, files included.
    Undo(UndoArgs),
    /// Redo the last undone step, files included.
    Redo(RedoArgs),
    /// List revisions or operations.
    Log(LogArgs),
    /// Show the predecessor evolution history of a change.
    Evolog(EvologArgs),
    /// Inspect signed operations and compare repository views between operations.
    #[command(subcommand)]
    Op(OpCommand),
    /// Show this computer's key, or who changed a path.
    Who(WhoArgs),
    /// Check the whole repository offline.
    Verify(VerifyArgs),
    /// Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline).
    Provenance(ProvenanceArgs),
    /// Pack loose objects into compressed packfiles and clean up stale files.
    Gc(GcArgs),
    /// Check local environment, repository health, stranded work, and stale locks (read-only).
    Doctor(DoctorArgs),
    /// Inspect or update repository configuration in `.ord/config`.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Create, warrant, verify, protect, or show proof bundles.
    #[command(subcommand)]
    Proof(ProofCommand),
    /// Identify this Ordinality binary.
    Version(VersionArgs),
    /// Run a command (a coding agent) under its own key.
    Agent(AgentArgs),
    /// Manage local-only enrollment pins, signed policies, and sync gates (no remote server).
    ///
    /// These subcommands manage local pins and policy state and never contact a remote host.
    #[command(subcommand, hide = true)]
    Hosted(Box<HostedCommand>),
    /// Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository.
    #[command(subcommand)]
    Git(GitCommand),
    /// List, view, create, review, or merge pull/merge requests across GitHub and GitLab.
    #[command(subcommand)]
    Pr(PrCommand),
    /// Inspect files at any revision without modifying the working copy.
    #[command(subcommand)]
    File(FileCommand),
    /// Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`).
    Blame(FileAnnotateArgs),
    /// Create, list, or delete lightweight tags.
    #[command(subcommand)]
    Tag(TagCommand),
    /// Export, list, label, and manage local trust for signer keys.
    #[command(subcommand)]
    Key(KeyCommand),
    /// Rehearse integrating several candidates without changing anything.
    #[command(subcommand, hide = true)]
    Rehearse(RehearseCommand),
    /// Binary-search revision history to isolate a regression without recording operations.
    #[command(subcommand)]
    Bisect(BisectCommand),
    /// Add, list, forget, or update linked workspaces sharing this repository.
    #[command(subcommand)]
    Workspace(WorkspaceCommand),
    /// Generate shell completion scripts for bash, zsh, fish, or powershell.
    Completions(CompletionsArgs),
    /// Generate a sanitized diagnostic bundle for bug reports (read-only).
    Bugreport(BugreportArgs),
}

/// Builds the full top-level `clap::Command` definition for `ord`.
pub(crate) fn build_cli_command() -> ClapCommand {
    Cli::command()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastPathCommand {
    Version,
    Status { no_snapshot: bool },
    ConfigList,
    ConfigPath,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FastPath {
    command: FastPathCommand,
    json: bool,
    change_dir: Vec<PathBuf>,
    repository: Option<PathBuf>,
}

impl FastPath {
    fn is_json(&self) -> bool {
        self.json
    }

    fn json_command(&self) -> Option<&'static str> {
        self.json.then_some(match self.command {
            FastPathCommand::Version => "version",
            FastPathCommand::Status { .. } => "status",
            FastPathCommand::ConfigList => "config list",
            FastPathCommand::ConfigPath => "config path",
        })
    }
}

fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    if let [single] = args {
        let s = single.as_os_str();
        if s == OsStr::new("--version") || s == OsStr::new("-V") {
            return Some(FastPath {
                command: FastPathCommand::Version,
                json: false,
                change_dir: Vec::new(),
                repository: None,
            });
        }
    }

    let mut json = false;
    let mut change_dir: Vec<PathBuf> = Vec::new();
    let mut repository: Option<PathBuf> = None;
    let mut idx: usize = 0;

    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if text == "--json" {
            if json {
                return None;
            }
            json = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "-C" {
            if repository.is_some() {
                return None;
            }
            let val = args.get(idx.saturating_add(1))?.to_str()?;
            if val.is_empty() || val.starts_with('-') {
                return None;
            }
            change_dir.push(PathBuf::from(val));
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-C") {
            if rest.is_empty() || rest.starts_with('-') || repository.is_some() {
                return None;
            }
            change_dir.push(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "-R" || text == "--repository" {
            if !change_dir.is_empty() || repository.is_some() {
                return None;
            }
            let val = args.get(idx.saturating_add(1))?.to_str()?;
            if val.is_empty() || val.starts_with('-') {
                return None;
            }
            repository = Some(PathBuf::from(val));
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("--repository=") {
            if rest.is_empty()
                || rest.starts_with('-')
                || !change_dir.is_empty()
                || repository.is_some()
            {
                return None;
            }
            repository = Some(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-R") {
            if rest.is_empty()
                || rest.starts_with('-')
                || !change_dir.is_empty()
                || repository.is_some()
            {
                return None;
            }
            repository = Some(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return None;
        }
        break;
    }

    let (cmd_os, tail) = args.get(idx..)?.split_first()?;
    let cmd = cmd_os.to_str()?;
    let command = match cmd {
        "version" => {
            for arg in tail {
                if arg.to_str()? == "--json" && !json {
                    json = true;
                } else {
                    return None;
                }
            }
            FastPathCommand::Version
        }
        "status" => {
            let mut no_snapshot = false;
            for arg in tail {
                match arg.to_str()? {
                    "--json" if !json => json = true,
                    "--no-snapshot" if !no_snapshot => no_snapshot = true,
                    _ => return None,
                }
            }
            FastPathCommand::Status { no_snapshot }
        }
        "config" => {
            let mut sub: Option<FastPathCommand> = None;
            for arg in tail {
                match arg.to_str()? {
                    "--json" if !json => json = true,
                    "list" if sub.is_none() => sub = Some(FastPathCommand::ConfigList),
                    "path" if sub.is_none() => sub = Some(FastPathCommand::ConfigPath),
                    _ => return None,
                }
            }
            sub?
        }
        _ => return None,
    };

    Some(FastPath {
        command,
        json,
        change_dir,
        repository,
    })
}

fn run_fast_path(
    fast: &FastPath,
    caller_cwd: Option<&Path>,
    sinks: Option<(OutputBuffer, OutputBuffer)>,
    presentation: Presentation,
) -> Result<(), CliError> {
    let resolved = match caller_cwd {
        Some(cwd) => RunContext::resolve_from(cwd, &fast.change_dir, fast.repository.as_deref())?,
        None => RunContext::resolve(&fast.change_dir, fast.repository.as_deref())?,
    };
    let base = match sinks {
        Some((stdout, stderr)) => resolved.with_output_buffers(stdout, stderr),
        None => resolved,
    };
    match fast.command {
        FastPathCommand::Version => {
            let version_presentation = if fast.json {
                Presentation::json()
            } else {
                Presentation::plain()
            };
            version::version(
                &VersionArgs {},
                &base.with_presentation(version_presentation),
            )
        }
        FastPathCommand::Status { no_snapshot } => status::status(
            &StatusArgs { no_snapshot },
            &base
                .with_presentation(presentation)
                .with_command_label("status"),
        ),
        FastPathCommand::ConfigList => config::config(
            &ConfigCommand::List(ConfigListArgs {
                global: false,
                local: false,
            }),
            &base
                .with_presentation(presentation)
                .with_command_label("config"),
        ),
        FastPathCommand::ConfigPath => config::config(
            &ConfigCommand::Path(ConfigPathArgs {
                global: false,
                local: false,
            }),
            &base
                .with_presentation(presentation)
                .with_command_label("config"),
        ),
    }
}

fn is_json_mode(cli: &Cli) -> bool {
    cli.global.json
        || matches!(
            &cli.command,
            Command::Provenance(args) if args.format == ProvenanceFormat::Json
        )
}

fn command_name(command: &Command) -> &'static str {
    match command {
        Command::Init(_) => "init",
        Command::Clone(_) => "clone",
        Command::Pull(_) => "pull",
        Command::Status(_) => "status",
        Command::Diff(_) => "diff",
        Command::Show(_) => "show",
        Command::RangeDiff(_) => "range-diff",
        Command::Save(_) => "save",
        Command::Describe(_) => "describe",
        Command::Squash(_) => "squash",
        Command::Split(_) => "split",
        Command::Abandon(_) => "abandon",
        Command::Rebase(_) => "rebase",
        Command::Merge(_) => "merge",
        Command::Duplicate(_) => "duplicate",
        Command::Resolve(_) => "resolve",
        Command::Restore(_) => "restore",
        Command::Shelve(cmd) => match cmd {
            ShelveCommand::Push(_) => "shelve push",
            ShelveCommand::List(_) => "shelve list",
            ShelveCommand::Show(_) => "shelve show",
            ShelveCommand::Apply(_) => "shelve apply",
            ShelveCommand::Pop(_) => "shelve pop",
            ShelveCommand::Drop(_) => "shelve drop",
        },
        Command::Apply(_) => "apply",
        Command::Undo(_) => "undo",
        Command::Redo(_) => "redo",
        Command::Log(_) => "log",
        Command::Evolog(_) => "evolog",
        Command::Op(cmd) => match cmd {
            OpCommand::Log(_) => "op log",
            OpCommand::Show(_) => "op show",
            OpCommand::Diff(_) => "op diff",
            OpCommand::Restore(_) => "op restore",
        },
        Command::Who(_) => "who",
        Command::Verify(_) => "verify",
        Command::Provenance(_) => "provenance",
        Command::Gc(_) => "gc",
        Command::Doctor(_) => "doctor",
        Command::Config(cmd) => match cmd {
            ConfigCommand::List(_) => "config list",
            ConfigCommand::Get(_) => "config get",
            ConfigCommand::Set(_) => "config set",
            ConfigCommand::Unset(_) => "config unset",
            ConfigCommand::Path(_) => "config path",
        },
        Command::Proof(cmd) => match cmd {
            ProofCommand::Create(_) => "proof create",
            ProofCommand::Warrant(_) => "proof warrant",
            ProofCommand::Verify(_) => "proof verify",
            ProofCommand::Protect(_) => "proof protect",
            ProofCommand::Show(_) => "proof show",
        },
        Command::Version(_) => "version",
        Command::Agent(args) => match &args.subcommand {
            Some(AgentCommand::List(_)) => "agent list",
            Some(AgentCommand::Show(_)) => "agent show",
            Some(AgentCommand::Diff(_)) => "agent diff",
            Some(AgentCommand::Policy(_)) => "agent policy",
            Some(AgentCommand::Close(_)) => "agent close",
            None => "agent",
        },
        Command::Hosted(cmd) => match &**cmd {
            HostedCommand::Preview(_) => "hosted preview",
            HostedCommand::Enroll(_) => "hosted enroll",
            HostedCommand::Unenroll(_) => "hosted unenroll",
            HostedCommand::Status(_) => "hosted status",
            HostedCommand::TrustPublisher(_) => "hosted trust-publisher",
            HostedCommand::PolicyImport(_) => "hosted policy-import",
            HostedCommand::DisableSync => "hosted disable-sync",
            HostedCommand::EnableSync => "hosted enable-sync",
            #[cfg(feature = "hosted-client")]
            HostedCommand::PolicyPull(_) => "hosted policy-pull",
            #[cfg(feature = "hosted-client")]
            HostedCommand::ProofPush(_) => "hosted proof-push",
            #[cfg(feature = "hosted-client")]
            HostedCommand::SyncStatus(_) => "hosted sync-status",
        },
        Command::Git(cmd) => match cmd {
            GitCommand::Colocate(_) => "git colocate",
            GitCommand::Sync(_) => "git sync",
            GitCommand::Clone(_) => "git clone",
            GitCommand::Fetch(_) => "git fetch",
            GitCommand::Pull(_) => "git pull",
            GitCommand::Push(_) => "git push",
            GitCommand::Lfs(_) => "git lfs",
            GitCommand::Submodule(_) => "git submodule",
            GitCommand::Mapping(_) => "git mapping",
        },
        Command::Pr(cmd) => match cmd {
            PrCommand::List(_) => "pr list",
            PrCommand::View(_) => "pr view",
            PrCommand::Create(_) => "pr create",
            PrCommand::Review(_) => "pr review",
            PrCommand::Merge(_) => "pr merge",
        },
        Command::File(cmd) => match cmd {
            FileCommand::Annotate(_) => "file annotate",
            FileCommand::Show(_) => "file show",
            FileCommand::List(_) => "file list",
            FileCommand::Search(_) => "file search",
        },
        Command::Blame(_) => "file annotate",
        Command::Branch(args) => match &args.subcommand {
            None | Some(BranchCommand::List(_)) => "branch list",
            Some(BranchCommand::Create(_)) => "branch create",
            Some(BranchCommand::Set(_)) => "branch set",
            Some(BranchCommand::Delete(_)) => "branch delete",
        },
        Command::Switch(_) => "switch",
        Command::Stash(args) => match &args.subcommand {
            None | Some(StashCommand::List(_)) => "stash list",
            Some(StashCommand::Push(_)) => "stash push",
            Some(StashCommand::Pop(_)) => "stash pop",
            Some(StashCommand::Drop(_)) => "stash drop",
        },
        Command::Tag(cmd) => match cmd {
            TagCommand::List(_) => "tag list",
            TagCommand::Set(_) => "tag set",
            TagCommand::Delete(_) => "tag delete",
        },
        Command::Key(cmd) => match cmd {
            KeyCommand::Export(_) => "key export",
            KeyCommand::List(_) => "key list",
            KeyCommand::Label(_) => "key label",
            KeyCommand::Trust(_) => "key trust",
            KeyCommand::Untrust(_) => "key untrust",
        },
        Command::Rehearse(cmd) => match cmd {
            RehearseCommand::Inventory(_) => "rehearse inventory",
            RehearseCommand::Pairs(_) => "rehearse pairs",
            RehearseCommand::Plan(_) => "rehearse plan",
            RehearseCommand::Package(_) => "rehearse package",
            RehearseCommand::Pr(_) => "rehearse pr",
        },
        Command::Bisect(cmd) => match cmd {
            BisectCommand::Start(_) => "bisect start",
            BisectCommand::Good(_) => "bisect good",
            BisectCommand::Bad(_) => "bisect bad",
            BisectCommand::Skip(_) => "bisect skip",
            BisectCommand::Run(_) => "bisect run",
            BisectCommand::Status(_) => "bisect status",
            BisectCommand::Reset(_) => "bisect reset",
        },
        Command::Workspace(cmd) => match cmd {
            WorkspaceCommand::Add(_) => "workspace add",
            WorkspaceCommand::List(_) => "workspace list",
            WorkspaceCommand::Forget(_) => "workspace forget",
            WorkspaceCommand::UpdateStale(_) => "workspace update-stale",
        },
        Command::Completions(_) => "completions",
        Command::Bugreport(_) => "bugreport",
    }
}

fn supports_json(command: &Command) -> bool {
    match command {
        Command::Describe(_) | Command::Squash(_) | Command::Split(_) | Command::Abandon(_) => {
            false
        }
        Command::File(FileCommand::Show(_)) | Command::Completions(_) => false,
        Command::Agent(args) if args.subcommand.is_none() => false,
        Command::Op(OpCommand::Restore(_)) => false,
        Command::Git(GitCommand::Lfs(_) | GitCommand::Submodule(_)) => false,
        Command::Stash(args) => matches!(args.subcommand, None | Some(StashCommand::List(_))),
        Command::Proof(ProofCommand::Protect(_)) => false,
        Command::Hosted(cmd) => match &**cmd {
            HostedCommand::Preview(_)
            | HostedCommand::Status(_)
            | HostedCommand::PolicyImport(_) => true,
            #[cfg(feature = "hosted-client")]
            HostedCommand::PolicyPull(_)
            | HostedCommand::ProofPush(_)
            | HostedCommand::SyncStatus(_) => true,
            HostedCommand::Enroll(_)
            | HostedCommand::Unenroll(_)
            | HostedCommand::TrustPublisher(_)
            | HostedCommand::DisableSync
            | HostedCommand::EnableSync => false,
        },
        Command::Tag(cmd) => matches!(cmd, TagCommand::List(_)),
        Command::Key(cmd) => matches!(cmd, KeyCommand::List(_)),
        _ => true,
    }
}

fn run_with_sinks(
    cli: &Cli,
    caller_cwd: Option<&Path>,
    sinks: Option<(OutputBuffer, OutputBuffer)>,
    presentation: Presentation,
) -> Result<(), CliError> {
    let is_json = is_json_mode(cli);
    if is_json && !supports_json(&cli.command) {
        return Err(CliError::JsonUnsupported {
            command: command_name(&cli.command),
        });
    }
    let verbosity = Verbosity::from_flags(cli.global.quiet && !is_json, cli.global.verbose);
    if let Command::Version(a) = &cli.command {
        let presentation = Presentation {
            verbosity,
            ..if is_json {
                Presentation::json()
            } else {
                Presentation::plain()
            }
        };
        let base = if !cli.global.change_dir.is_empty() || cli.global.repository.is_some() {
            let resolved = match caller_cwd {
                Some(cwd) => RunContext::resolve_from(
                    cwd,
                    &cli.global.change_dir,
                    cli.global.repository.as_deref(),
                )?,
                None => {
                    RunContext::resolve(&cli.global.change_dir, cli.global.repository.as_deref())?
                }
            };
            presentation.verbose(&format!(
                "working directory: {}",
                crate::display::escape(resolved.repo_dir().as_os_str().as_encoded_bytes())
            ));
            resolved
        } else {
            presentation.verbose("running command: version");
            match caller_cwd {
                Some(cwd) => RunContext::resolve_from(cwd, &[], None)?,
                None => RunContext::current()?,
            }
        };
        let ctx = match sinks {
            Some((stdout, stderr)) => base.with_output_buffers(stdout, stderr),
            None => base,
        }
        .with_presentation(presentation);
        return version::version(a, &ctx);
    }
    let resolved = match caller_cwd {
        Some(cwd) => RunContext::resolve_from(
            cwd,
            &cli.global.change_dir,
            cli.global.repository.as_deref(),
        )?,
        None => RunContext::resolve(&cli.global.change_dir, cli.global.repository.as_deref())?,
    };
    let ctx = match sinks {
        Some((stdout, stderr)) => resolved.with_output_buffers(stdout, stderr),
        None => resolved,
    }
    .with_presentation(presentation)
    .with_lock_timeout(cli.global.lock_timeout)
    .with_command_label(command_label(&cli.command));
    presentation.verbose(&format!(
        "working directory: {}",
        crate::display::escape(ctx.repo_dir().as_os_str().as_encoded_bytes())
    ));
    match &cli.command {
        Command::Init(a) => init::init(a, &ctx),
        Command::Clone(a) => git::clone_top(a, &ctx),
        Command::Pull(a) => git::pull_top(a, &ctx),
        Command::Status(a) => status::status(a, &ctx),
        Command::Diff(a) => diff::diff(a, &ctx),
        Command::Show(a) => show::show(a, &ctx),
        Command::RangeDiff(a) => range_diff::range_diff(a, &ctx),
        Command::Save(a) => save::save(a, &ctx),
        Command::Branch(a) => branch::branch(a, &ctx),
        Command::Switch(a) => switch::switch(a, &ctx),
        Command::Stash(a) => stash::stash(a, &ctx),
        Command::Describe(a) => describe::describe(a, &ctx),
        Command::Squash(a) => squash::squash(a, &ctx),
        Command::Split(a) => split::split(a, &ctx),
        Command::Abandon(a) => abandon::abandon(a, &ctx),
        Command::Rebase(a) => rebase::rebase(a, &ctx),
        Command::Merge(a) => merge::merge(a, &ctx),
        Command::Duplicate(a) => duplicate::duplicate(a, &ctx),
        Command::Resolve(a) => resolve::resolve(a, &ctx),
        Command::Restore(a) => restore::restore(a, &ctx),
        Command::Shelve(command) => shelve::shelve(command, &ctx),
        Command::Apply(a) => apply::apply(a, &ctx),
        Command::Undo(a) if a.run.is_some() => undo_run::undo_run(a, &ctx),
        Command::Undo(a) if a.revision.is_some() => undo_revision::undo_revision(a, &ctx),
        Command::Undo(a) => undo::undo(a, &ctx),
        Command::Redo(a) => redo::redo(a, &ctx),
        Command::Log(a) => log::log(a, &ctx),
        Command::Evolog(a) => evolog::evolog(a, &ctx),
        Command::Op(command) => op::op(command, &ctx),
        Command::Who(a) => who::who(a, &ctx),
        Command::Verify(a) => verify::verify(a, &ctx),
        Command::Provenance(a) => provenance::provenance(a, &ctx),
        Command::Gc(a) => gc::gc(a, &ctx),
        Command::Doctor(a) => doctor::doctor(a, &ctx),
        Command::Config(command) => config::config(command, &ctx),
        Command::Proof(command) => proof_show::proof(command, &ctx),
        Command::Version(a) => version::version(a, &ctx),
        Command::Agent(a) => agent::agent(a, &ctx),
        Command::Hosted(command) => hosted::hosted(command, &ctx),
        Command::Git(command) => git::git(command, &ctx),
        Command::Pr(command) => pr::pr(command, &ctx),
        Command::File(command) => file::file(command, &ctx),
        Command::Blame(a) => file::annotate(a, &ctx),
        Command::Tag(command) => tag::tag(command, &ctx),
        Command::Key(command) => key::key(command, &ctx),
        Command::Rehearse(command) => rehearse::rehearse(command, &ctx),
        Command::Bisect(command) => bisect::bisect(command, &ctx),
        Command::Workspace(command) => workspace::workspace(command, &ctx),
        Command::Completions(a) => completions::completions(a, &ctx),
        Command::Bugreport(a) => bugreport::bugreport(a, &ctx),
    }
}

fn command_label(command: &Command) -> &'static str {
    match command {
        Command::Init(_) => "init",
        Command::Clone(_) => "clone",
        Command::Pull(_) => "pull",
        Command::Status(_) => "status",
        Command::Diff(_) => "diff",
        Command::Show(_) => "show",
        Command::RangeDiff(_) => "range-diff",
        Command::Save(_) => "save",
        Command::Describe(_) => "describe",
        Command::Squash(_) => "squash",
        Command::Split(_) => "split",
        Command::Abandon(_) => "abandon",
        Command::Rebase(_) => "rebase",
        Command::Merge(_) => "merge",
        Command::Duplicate(_) => "duplicate",
        Command::Resolve(_) => "resolve",
        Command::Restore(_) => "restore",
        Command::Apply(_) => "apply",
        Command::Undo(_) => "undo",
        Command::Redo(_) => "redo",
        Command::Log(_) => "log",
        Command::Evolog(_) => "evolog",
        Command::Op(_) => "op",
        Command::Who(_) => "who",
        Command::Verify(_) => "verify",
        Command::Provenance(_) => "provenance",
        Command::Gc(_) => "gc",
        Command::Config(_) => "config",
        Command::Proof(_) => "proof",
        Command::Version(_) => "version",
        Command::Agent(_) => "agent",
        Command::Hosted(_) => "hosted",
        Command::Git(_) => "git",
        Command::Pr(_) => "pr",
        Command::File(_) => "file",
        Command::Blame(_) => "blame",
        Command::Branch(_) => "branch",
        Command::Switch(_) => "switch",
        Command::Stash(_) => "stash",
        Command::Tag(_) => "tag",
        Command::Key(_) => "key",
        Command::Rehearse(_) => "rehearse",
        Command::Bisect(_) => "bisect",
        Command::Workspace(_) => "workspace",
        Command::Shelve(_) => "shelve",
        Command::Doctor(_) => "doctor",
        Command::Completions(_) => "completions",
        Command::Bugreport(_) => "bugreport",
    }
}

fn json_command(cli: &Cli) -> Option<&'static str> {
    is_json_mode(cli).then(|| command_name(&cli.command))
}

fn write_cli_error(ctx: &RunContext, e: &CliError) {
    let rendered = e.diagnostic().render_terminal();
    ctx.write_error(rendered.strip_prefix("ord: ").unwrap_or(&rendered));
}

fn finish_exit_code(
    result: Result<(), CliError>,
    json_cmd: Option<&'static str>,
    is_proof_verify: bool,
    ctx: &RunContext,
) -> u8 {
    match result {
        Ok(()) => 0,
        Err(e) => {
            if let CliError::ProofCreate {
                output,
                exit_code,
                to_stderr,
            }
            | CliError::ProofVerify {
                output,
                exit_code,
                to_stderr,
            } = &e
            {
                if *to_stderr {
                    ctx.write_stderr(output);
                } else {
                    let _ = ctx.print_stdout(output);
                }
                return *exit_code;
            }
            if let CliError::RehearseExit { exit_code } = &e {
                return *exit_code;
            }
            if let Some(command) = json_cmd {
                crate::json::eprint_error_stream(ctx, command, &e);
                return 1;
            }
            if is_proof_verify && matches!(e, CliError::Io { .. }) {
                write_cli_error(ctx, &e);
                return 74;
            }
            write_cli_error(ctx, &e);
            1
        }
    }
}

/// Parse command-line arguments and execute the requested `ord` subcommand,
/// returning the process exit code (0 success, 1 failure, 2 usage error,
/// 3 incomplete proof evidence).
pub fn run_binary() -> ExitCode {
    crate::ensure_dead_run_closer_registered();
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if let Some(rest) = raw_args.get(1..) {
        if let Some(topic_text) = help_topic_text(rest) {
            let _ = std::io::Write::write_all(&mut std::io::stdout(), topic_text.as_bytes());
            return ExitCode::SUCCESS;
        }
        if let Some(fast) = match_fast_path(rest) {
            let is_json = fast.is_json();
            let presentation =
                Presentation::resolve(ColorChoice::Auto, false, None, is_json, Verbosity::Normal);
            let _stderr_guard = helpers::set_stderr_color_guard(presentation.stderr_color);
            let result = run_fast_path(&fast, None, None, presentation);
            if result.is_ok() {
                return ExitCode::SUCCESS;
            }
            let ctx = match RunContext::current() {
                Ok(ctx) => ctx.with_presentation(presentation),
                Err(e) => {
                    let rendered = e.diagnostic().render_terminal();
                    helpers::write_error(rendered.strip_prefix("ord: ").unwrap_or(&rendered));
                    return ExitCode::FAILURE;
                }
            };
            return ExitCode::from(finish_exit_code(result, fast.json_command(), false, &ctx));
        }
    }

    let (early_color, early_json) = color::scan_color_and_json(&raw_args);
    let expanded_args = match expand_cli_aliases_from(None, raw_args) {
        Ok(args) => args,
        Err(e) => {
            let stderr_color = Presentation::resolve_stderr_color(early_color, early_json);
            let _stderr_guard = helpers::set_stderr_color_guard(stderr_color);
            let rendered = e.diagnostic().render_terminal();
            helpers::write_error(rendered.strip_prefix("ord: ").unwrap_or(&rendered));
            return ExitCode::FAILURE;
        }
    };
    let cli = match dispatch::parse_cli_from(&expanded_args) {
        Ok(cli) => cli,
        Err(err) => {
            if dispatch::targets_proof_verify(&expanded_args)
                && !matches!(
                    err.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                )
            {
                let _ = err.print();
                return ExitCode::from(64);
            }
            err.exit();
        }
    };
    let is_proof_verify = matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)));
    let json_cmd = json_command(&cli);
    if cli.global.quiet && json_cmd.is_some() {
        let mut cmd = Cli::command();
        cmd.error(
            ErrorKind::ArgumentConflict,
            "--json can't be combined with --quiet",
        )
        .exit();
    }
    let verbosity =
        Verbosity::from_flags(cli.global.quiet && json_cmd.is_none(), cli.global.verbose);
    let presentation = Presentation::resolve(
        cli.global.color,
        cli.global.no_pager,
        cli.global.time,
        json_cmd.is_some(),
        verbosity,
    );
    let _stderr_guard = helpers::set_stderr_color_guard(presentation.stderr_color);
    let ctx = RunContext::current();
    match ctx {
        Ok(ctx) => {
            let ctx = ctx.with_presentation(presentation);
            ExitCode::from(finish_exit_code(
                run_with_sinks(&cli, None, None, presentation),
                json_cmd,
                is_proof_verify,
                &ctx,
            ))
        }
        Err(e) => {
            let rendered = e.diagnostic().render_terminal();
            helpers::write_error(rendered.strip_prefix("ord: ").unwrap_or(&rendered));
            ExitCode::FAILURE
        }
    }
}
