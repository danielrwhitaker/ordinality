//! `ord git colocate` and `ord git sync` (M3 Requirement 4), and the
//! machine-readable `ord git mapping`.

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::json::{self, Json};
use crate::keys::current_signer;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::CliError;

/// Commands for the colocated Git bridge.
#[derive(Debug, Subcommand)]
pub enum GitCommand {
    /// Set up colocation with Git.
    Colocate,
    /// Import from and export to colocated Git.
    Sync,
    /// List every Git commit the Repository records, with its Revision.
    Mapping(MappingArgs),
}

/// Arguments of `ord git mapping`.
#[derive(Debug, Args)]
pub struct MappingArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Runs a Git bridge command.
pub fn git(command: &GitCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        GitCommand::Colocate => colocate(ctx),
        GitCommand::Sync => sync(ctx),
        GitCommand::Mapping(args) => mapping(args, ctx),
    }
}

/// Opens the repository with its writing lock and loads this command's signer.
fn open_write(
    ctx: &RunContext,
) -> Result<(Repo, OpIndex, crate::keys::Signer, KeyStore), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let (idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    Ok((repo, idx, signer, key_store))
}

/// Prints `<Git_ID> <Revision>` per line, sorted, for every Git commit in the
/// replayed Mapping, including commits of older and undone exports and imports.
/// Reads under the shared lock, like `ord log`, and never reads `.git`.
fn mapping(args: &MappingArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::log::open_index(&repo)?;
    let mapping = crate::git::mapping::load(&repo, &idx)?;
    let mut entries: Vec<(String, String)> = mapping
        .commits()
        .map(|(git, revision)| (hex::encode(git.bytes()), revision.render()))
        .collect();
    entries.sort_unstable();
    if args.json {
        let entries = entries
            .into_iter()
            .map(|(git, revision)| {
                Json::Object(vec![
                    ("git", Json::text(git)),
                    ("revision", Json::text(revision)),
                ])
            })
            .collect();
        super::log::print(&json::success(
            "git mapping",
            Json::Object(vec![("entries", Json::Array(entries))]),
        ))
    } else {
        let mut lines = String::new();
        for (git, revision) in entries {
            lines.push_str(&format!("{git} {revision}\n"));
        }
        super::log::print(&lines)
    }
}

fn colocate(ctx: &RunContext) -> Result<(), CliError> {
    let (repo, mut idx, signer, key_store) = open_write(ctx)?;
    if crate::git::colocate::read_config(&repo)?.is_some() {
        return super::save::write_stdout("already colocated with Git; nothing to do\n");
    }
    crate::git::colocate::colocate(&repo)?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    super::save::print_snapshot_warnings(&report);
    super::finish(&repo, &mut idx, &signer)?;
    super::save::write_stdout(
        "colocated with Git; use Git normally, or run 'ord git sync' for an explicit sync\n",
    )
}

fn sync(ctx: &RunContext) -> Result<(), CliError> {
    let (repo, mut idx, signer, key_store) = open_write(ctx)?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    super::save::print_snapshot_warnings(&report);
    super::finish_sync(&repo, &mut idx, &signer)?;
    if crate::git::colocate::is_colocated(&repo) {
        super::save::write_stdout(
            "ran the Git bridge sync; continue with the next ord or Git command\n",
        )
    } else {
        super::save::write_stdout(
            "snapshotted the working copy; no colocated Git repository is configured, so the bridge did not run; run 'ord git colocate' to set it up\n",
        )
    }
}
