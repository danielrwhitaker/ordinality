//! The `ord` binary: parses arguments and maps each command's result to an
//! exit status: 0 success, 1 any failed operation, 2 usage errors, which
//! `clap` reports itself (Requirement 18.1).

// No panics on input data (Requirements 1.2, 18.2). Tests may unwrap and index.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![deny(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Parser, Subcommand};
use pqvcs_cli::commands::agent::{self, AgentArgs, AgentCommand};
use pqvcs_cli::commands::config::{self, ConfigCommand};
use pqvcs_cli::commands::git::{self, GitCommand};
use pqvcs_cli::commands::hosted::{self, HostedCommand};
use pqvcs_cli::commands::init::{self, InitArgs};
use pqvcs_cli::commands::log::{self, LogArgs};
use pqvcs_cli::commands::proof_show::{self, ProofCommand};
use pqvcs_cli::commands::resolve::{self, ResolveArgs};
use pqvcs_cli::commands::restore::{self, RestoreArgs};
use pqvcs_cli::commands::save::{self, SaveArgs};
use pqvcs_cli::commands::undo::{self, UndoArgs};
use pqvcs_cli::commands::verify::VerifyArgs;
use pqvcs_cli::commands::version::{self, VersionArgs};
use pqvcs_cli::commands::who::{self, WhoArgs};
use pqvcs_cli::commands::{status, undo_run, verify, RunContext};
use pqvcs_cli::CliError;

/// Signed, undoable version control for one computer. Every change is
/// recorded as a signed operation, and `ord undo` takes it back.
#[derive(Debug, Parser)]
#[command(name = "ord", arg_required_else_help = true)]
struct Cli {
    /// Run as if ord was started in <PATH> instead of the current directory.
    /// May be repeated; each path is resolved relative to the previous one.
    #[arg(
        short = 'C',
        value_name = "PATH",
        global = true,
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
        conflicts_with = "change_dir"
    )]
    repository: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a repository in the current or target directory.
    Init(InitArgs),
    /// Show what changed in the working copy.
    Status,
    /// Describe the current change and start a new one.
    Save(SaveArgs),
    /// Inspect and resolve working-copy conflicts.
    Resolve(ResolveArgs),
    /// Take files back from another revision.
    Restore(RestoreArgs),
    /// Take back the last step, files included.
    Undo(UndoArgs),
    /// List revisions or operations.
    Log(LogArgs),
    /// Show this computer's key, or who changed a path.
    Who(WhoArgs),
    /// Check the whole repository offline.
    Verify(VerifyArgs),
    /// Inspect or update repository configuration in `.sor/config`.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Inspect or verify a proof bundle.
    #[command(subcommand)]
    Proof(ProofCommand),
    /// Identify this Ordinality binary.
    Version(VersionArgs),
    /// Run a command (a coding agent) under its own key.
    Agent(AgentArgs),
    /// Preview or pin hosted enrollment, import signed policy, and control local sync.
    #[command(subcommand)]
    Hosted(Box<HostedCommand>),
    /// Set up or sync a colocated Git repository.
    #[command(subcommand)]
    Git(GitCommand),
}

fn run(cli: &Cli) -> Result<(), CliError> {
    let ctx = RunContext::resolve(&cli.change_dir, cli.repository.as_deref())?;
    match &cli.command {
        Command::Init(a) => init::init(a, &ctx),
        Command::Status => status::status(&ctx),
        Command::Save(a) => save::save(a, &ctx),
        Command::Resolve(a) => resolve::resolve(a, &ctx),
        Command::Restore(a) => restore::restore(a, &ctx),
        Command::Undo(a) if a.run.is_some() => undo_run::undo_run(a, &ctx),
        Command::Undo(a) => undo::undo(a, &ctx),
        Command::Log(a) => log::log(a, &ctx),
        Command::Who(a) => who::who(a, &ctx),
        Command::Verify(a) => verify::verify(a, &ctx),
        Command::Config(command) => config::config(command, &ctx),
        Command::Proof(command) => proof_show::proof(command, &ctx),
        Command::Version(a) => version::version(a),
        Command::Agent(a) => agent::agent(a, &ctx),
        Command::Hosted(command) => hosted::hosted(command, &ctx),
        Command::Git(command) => git::git(command, &ctx),
    }
}

fn json_command(command: &Command) -> Option<&'static str> {
    match command {
        Command::Version(args) if args.json => Some("version"),
        Command::Verify(args) if args.json => Some("verify"),
        Command::Config(command) => match command {
            ConfigCommand::List(args) if args.json => Some("config list"),
            ConfigCommand::Get(args) if args.json => Some("config get"),
            ConfigCommand::Set(args) if args.json => Some("config set"),
            ConfigCommand::Unset(args) if args.json => Some("config unset"),
            ConfigCommand::Path(args) if args.json => Some("config path"),
            _ => None,
        },
        Command::Proof(ProofCommand::Create(args)) if args.json => Some("proof create"),
        Command::Proof(ProofCommand::Verify(args)) if args.json => Some("proof verify"),
        Command::Proof(ProofCommand::Show(args)) if args.json => Some("proof show"),
        Command::Hosted(command) => match &**command {
            HostedCommand::Preview(args) if args.json => Some("hosted preview"),
            HostedCommand::Status(args) if args.json => Some("hosted status"),
            HostedCommand::PolicyImport(args) if args.json => Some("hosted policy-import"),
            _ => None,
        },
        Command::Git(GitCommand::Mapping(args)) if args.json => Some("git mapping"),
        Command::Agent(args) => match &args.subcommand {
            Some(AgentCommand::List(list_args)) if list_args.json => Some("agent list"),
            Some(AgentCommand::Show(show_args)) if show_args.json => Some("agent show"),
            _ => None,
        },
        _ => None,
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if let CliError::ProofCreate { exit_code } = &e {
                return ExitCode::from(*exit_code);
            }
            if let CliError::ProofVerify { output, exit_code } = &e {
                print!("{output}");
                return ExitCode::from(*exit_code);
            }
            if matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)))
                && matches!(e, CliError::Io { .. })
            {
                eprintln!("ord: {e}");
                return ExitCode::from(74);
            }
            if let Some(command) = json_command(&cli.command) {
                eprintln!("{}", pqvcs_cli::json::error(command, &e).trim_end());
            } else {
                eprintln!("ord: {e}");
            }
            ExitCode::FAILURE
        }
    }
}
