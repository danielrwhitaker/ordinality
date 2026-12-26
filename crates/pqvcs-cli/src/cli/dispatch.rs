//! Two-stage lazy `clap` subcommand dispatch for `ord`.
//!
//! Stage one scans `expanded_args` past leading global flags to identify the
//! top-level subcommand (including visible aliases `bookmark` and `checkout`,
//! and optional nested child subcommand for subcommand groups). Stage two
//! builds a scoped `clap::Command` containing only [`GlobalArgs`] and the
//! selected subcommand. Top-level help requests (`ord`, `-h`, `--help`, bare
//! `help`, and valid leading global flags followed by `-h`/`--help`/`help`)
//! render from a shallow top-level command without nested subcommands or
//! subcommand-specific arguments, falling back to full [`Cli::try_parse_from`]
//! for unknown flags, unknown subcommands, version flags, or `help <cmd>`.

use std::ffi::{OsStr, OsString};

use clap::{Args, Command as ClapCommand, FromArgMatches, Subcommand};

mod nested;

pub(super) use nested::NestedChild;

use super::color::{apply_clap_color, resolve_clap_color_choice};
use super::help::{with_categorized_help, CLI_AFTER_HELP};
use super::{Cli, Command, GlobalArgs};
use crate::commands::abandon::AbandonArgs;
use crate::commands::agent::AgentArgs;
use crate::commands::apply::ApplyArgs;
use crate::commands::bisect::BisectCommand;
use crate::commands::branch::BranchArgs;
use crate::commands::bugreport::BugreportArgs;
use crate::commands::completions::CompletionsArgs;
use crate::commands::config::ConfigCommand;
use crate::commands::describe::DescribeArgs;
use crate::commands::diff::DiffArgs;
use crate::commands::doctor::DoctorArgs;
use crate::commands::duplicate::DuplicateArgs;
use crate::commands::evolog::EvologArgs;
use crate::commands::file::{FileAnnotateArgs, FileCommand};
use crate::commands::gc::GcArgs;
use crate::commands::git::{CloneArgs, GitCommand, PullArgs};
use crate::commands::hosted::HostedCommand;
use crate::commands::init::InitArgs;
use crate::commands::key::KeyCommand;
use crate::commands::log::LogArgs;
use crate::commands::merge::MergeArgs;
use crate::commands::op::OpCommand;
use crate::commands::pr::PrCommand;
use crate::commands::proof_show::ProofCommand;
use crate::commands::provenance::ProvenanceArgs;
use crate::commands::range_diff::RangeDiffArgs;
use crate::commands::rebase::RebaseArgs;
use crate::commands::redo::RedoArgs;
use crate::commands::rehearse::RehearseCommand;
use crate::commands::resolve::ResolveArgs;
use crate::commands::restore::RestoreArgs;
use crate::commands::save::SaveArgs;
use crate::commands::shelve::ShelveCommand;
use crate::commands::show::ShowArgs;
use crate::commands::split::SplitArgs;
use crate::commands::squash::SquashArgs;
use crate::commands::stash::StashArgs;
use crate::commands::status::StatusArgs;
use crate::commands::switch::SwitchArgs;
use crate::commands::tag::TagCommand;
use crate::commands::undo::UndoArgs;
use crate::commands::verify::VerifyArgs;
use crate::commands::version::{self, VersionArgs};
use crate::commands::who::WhoArgs;
use crate::commands::workspace::WorkspaceCommand;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TopCommand {
    Init,
    Clone,
    Pull,
    Status,
    Diff,
    Show,
    RangeDiff,
    Save,
    Branch,
    Switch,
    Stash,
    Describe,
    Squash,
    Split,
    Abandon,
    Rebase,
    Merge,
    Duplicate,
    Resolve,
    Restore,
    Shelve,
    Apply,
    Undo,
    Redo,
    Log,
    Evolog,
    Op,
    Who,
    Verify,
    Provenance,
    Gc,
    Doctor,
    Config,
    Proof,
    Version,
    Agent,
    Hosted,
    Git,
    Pr,
    File,
    Blame,
    Tag,
    Key,
    Rehearse,
    Bisect,
    Workspace,
    Completions,
    Bugreport,
}

impl TopCommand {
    /// All top-level commands in exact [`Command`] enum declaration order.
    pub(super) const ALL: [Self; 48] = [
        Self::Init,
        Self::Clone,
        Self::Pull,
        Self::Status,
        Self::Diff,
        Self::Show,
        Self::RangeDiff,
        Self::Save,
        Self::Branch,
        Self::Switch,
        Self::Stash,
        Self::Describe,
        Self::Squash,
        Self::Split,
        Self::Abandon,
        Self::Rebase,
        Self::Merge,
        Self::Duplicate,
        Self::Resolve,
        Self::Restore,
        Self::Shelve,
        Self::Apply,
        Self::Undo,
        Self::Redo,
        Self::Log,
        Self::Evolog,
        Self::Op,
        Self::Who,
        Self::Verify,
        Self::Provenance,
        Self::Gc,
        Self::Doctor,
        Self::Config,
        Self::Proof,
        Self::Version,
        Self::Agent,
        Self::Hosted,
        Self::Git,
        Self::Pr,
        Self::File,
        Self::Blame,
        Self::Tag,
        Self::Key,
        Self::Rehearse,
        Self::Bisect,
        Self::Workspace,
        Self::Completions,
        Self::Bugreport,
    ];

    pub(super) fn from_name(name: &str) -> Option<Self> {
        match name {
            "init" => Some(Self::Init),
            "clone" => Some(Self::Clone),
            "pull" => Some(Self::Pull),
            "status" => Some(Self::Status),
            "diff" => Some(Self::Diff),
            "show" => Some(Self::Show),
            "range-diff" => Some(Self::RangeDiff),
            "save" => Some(Self::Save),
            "branch" | "bookmark" => Some(Self::Branch),
            "switch" | "checkout" => Some(Self::Switch),
            "stash" => Some(Self::Stash),
            "describe" => Some(Self::Describe),
            "squash" => Some(Self::Squash),
            "split" => Some(Self::Split),
            "abandon" => Some(Self::Abandon),
            "rebase" => Some(Self::Rebase),
            "merge" => Some(Self::Merge),
            "duplicate" => Some(Self::Duplicate),
            "resolve" => Some(Self::Resolve),
            "restore" => Some(Self::Restore),
            "shelve" => Some(Self::Shelve),
            "apply" => Some(Self::Apply),
            "undo" => Some(Self::Undo),
            "redo" => Some(Self::Redo),
            "log" => Some(Self::Log),
            "evolog" => Some(Self::Evolog),
            "op" => Some(Self::Op),
            "who" => Some(Self::Who),
            "verify" => Some(Self::Verify),
            "provenance" => Some(Self::Provenance),
            "gc" => Some(Self::Gc),
            "doctor" => Some(Self::Doctor),
            "config" => Some(Self::Config),
            "proof" => Some(Self::Proof),
            "version" => Some(Self::Version),
            "agent" => Some(Self::Agent),
            "hosted" => Some(Self::Hosted),
            "git" => Some(Self::Git),
            "pr" => Some(Self::Pr),
            "file" => Some(Self::File),
            "blame" => Some(Self::Blame),
            "tag" => Some(Self::Tag),
            "key" => Some(Self::Key),
            "rehearse" => Some(Self::Rehearse),
            "bisect" => Some(Self::Bisect),
            "workspace" => Some(Self::Workspace),
            "completions" => Some(Self::Completions),
            "bugreport" => Some(Self::Bugreport),
            _ => None,
        }
    }

    pub(super) fn cli_name(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Clone => "clone",
            Self::Pull => "pull",
            Self::Status => "status",
            Self::Diff => "diff",
            Self::Show => "show",
            Self::RangeDiff => "range-diff",
            Self::Save => "save",
            Self::Branch => "branch",
            Self::Switch => "switch",
            Self::Stash => "stash",
            Self::Describe => "describe",
            Self::Squash => "squash",
            Self::Split => "split",
            Self::Abandon => "abandon",
            Self::Rebase => "rebase",
            Self::Merge => "merge",
            Self::Duplicate => "duplicate",
            Self::Resolve => "resolve",
            Self::Restore => "restore",
            Self::Shelve => "shelve",
            Self::Apply => "apply",
            Self::Undo => "undo",
            Self::Redo => "redo",
            Self::Log => "log",
            Self::Evolog => "evolog",
            Self::Op => "op",
            Self::Who => "who",
            Self::Verify => "verify",
            Self::Provenance => "provenance",
            Self::Gc => "gc",
            Self::Doctor => "doctor",
            Self::Config => "config",
            Self::Proof => "proof",
            Self::Version => "version",
            Self::Agent => "agent",
            Self::Hosted => "hosted",
            Self::Git => "git",
            Self::Pr => "pr",
            Self::File => "file",
            Self::Blame => "blame",
            Self::Tag => "tag",
            Self::Key => "key",
            Self::Rehearse => "rehearse",
            Self::Bisect => "bisect",
            Self::Workspace => "workspace",
            Self::Completions => "completions",
            Self::Bugreport => "bugreport",
        }
    }

    pub(super) fn is_hidden(self) -> bool {
        matches!(self, Self::Hosted | Self::Rehearse)
    }

    pub(super) fn is_group(self) -> bool {
        matches!(
            self,
            Self::Op
                | Self::Shelve
                | Self::Config
                | Self::Proof
                | Self::Hosted
                | Self::Git
                | Self::Pr
                | Self::File
                | Self::Tag
                | Self::Key
                | Self::Rehearse
                | Self::Bisect
                | Self::Workspace
        )
    }

    pub(super) fn is_hybrid_group(self) -> bool {
        matches!(self, Self::Agent | Self::Branch | Self::Stash)
    }

    pub(super) fn has_subcommands(self) -> bool {
        self.is_group() || self.is_hybrid_group()
    }

    fn apply_about(self, cmd: ClapCommand) -> ClapCommand {
        match self {
            Self::Init => cmd
                .about("Create a repository in the current or target directory")
                .long_about(None),
            Self::Clone => cmd
                .about("Clone a Git repository and initialize Ordinality colocation in one step")
                .long_about(None),
            Self::Pull => cmd
                .about("Fetch from a Git remote and integrate upstream commits into the active branch")
                .long_about(None),
            Self::Status => cmd
                .about("Show what changed in the working copy")
                .long_about(None),
            Self::Diff => cmd
                .about("Show line-level changes in the working copy or between revisions")
                .long_about(None),
            Self::Show => cmd
                .about("Show revision metadata, signer provenance, and diff output")
                .long_about(None),
            Self::RangeDiff => cmd
                .about("Compare two revision ranges or a revision against its predecessor using Change_IDs")
                .long_about(None),
            Self::Save => cmd
                .about("Describe the current change and start a new one")
                .long_about(None),
            Self::Branch => cmd
                .about("List, create, move, or delete named branches")
                .long_about(None)
                .visible_alias("bookmark"),
            Self::Switch => cmd
                .about("Switch the working copy onto a branch or revision")
                .long_about(None)
                .visible_alias("checkout"),
            Self::Stash => cmd
                .about("Stash, list, pop, or drop uncommitted working-copy edits")
                .long_about(None),
            Self::Describe => cmd
                .about("Update the description of a revision")
                .long_about(None),
            Self::Squash => cmd
                .about("Fold changes from one revision into another")
                .long_about(None),
            Self::Split => cmd
                .about("Partition a revision into two sequential revisions by path")
                .long_about(None),
            Self::Abandon => cmd
                .about("Remove revisions from the active history and reparent their children")
                .long_about(None),
            Self::Rebase => cmd
                .about("Rebase revisions onto a new destination, preserving conflicts")
                .long_about(None),
            Self::Merge => cmd
                .about("Merge two or more revisions into a multi-parent change")
                .long_about(None),
            Self::Duplicate => cmd
                .about("Copy revisions with new Change_IDs, optionally onto a new destination")
                .long_about(None),
            Self::Resolve => cmd
                .about("Inspect and resolve working-copy conflicts")
                .long_about(None),
            Self::Restore => cmd
                .about("Take files back from another revision")
                .long_about(None),
            Self::Shelve => cmd
                .about("Park and reapply uncommitted working-copy edits as named local shelves")
                .long_about(None),
            Self::Apply => cmd
                .about("Apply unified diff patches to the working copy")
                .long_about(None),
            Self::Undo => cmd
                .about("Take back the last step, files included")
                .long_about(None),
            Self::Redo => cmd
                .about("Redo the last undone step, files included")
                .long_about(None),
            Self::Log => cmd.about("List revisions or operations").long_about(None),
            Self::Evolog => cmd
                .about("Show the predecessor evolution history of a change")
                .long_about(None),
            Self::Op => cmd
                .about("Inspect signed operations and compare repository views between operations")
                .long_about(None),
            Self::Who => cmd
                .about("Show this computer's key, or who changed a path")
                .long_about(None),
            Self::Verify => cmd
                .about("Check the whole repository offline")
                .long_about(None),
            Self::Provenance => cmd
                .about("Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline)")
                .long_about(None),
            Self::Gc => cmd
                .about("Pack loose objects into compressed packfiles and clean up stale files")
                .long_about(None),
            Self::Doctor => cmd
                .about("Check local environment, repository health, stranded work, and stale locks (read-only)")
                .long_about(None),
            Self::Config => cmd
                .about("Inspect or update repository configuration in `.ord/config`")
                .long_about(None),
            Self::Proof => cmd
                .about("Create, warrant, verify, protect, or show proof bundles")
                .long_about(None),
            Self::Version => cmd
                .about("Identify this Ordinality binary")
                .long_about(None),
            Self::Agent => cmd
                .about("Run a command (a coding agent) under its own key")
                .long_about(None),
            Self::Hosted => cmd
                .about("Manage local-only enrollment pins, signed policies, and sync gates (no remote server)")
                .long_about("Manage local-only enrollment pins, signed policies, and sync gates (no remote server).\n\nThese subcommands manage local pins and policy state and never contact a remote host.")
                .hide(true),
            Self::Git => cmd
                .about("Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository")
                .long_about(None),
            Self::Pr => cmd
                .about("List, view, create, review, or merge pull/merge requests across GitHub and GitLab")
                .long_about(None),
            Self::File => cmd
                .about("Inspect files at any revision without modifying the working copy")
                .long_about(None),
            Self::Blame => cmd
                .about("Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`)")
                .long_about(None),
            Self::Tag => cmd
                .about("Create, list, or delete lightweight tags")
                .long_about(None),
            Self::Key => cmd
                .about("Export, list, label, and manage local trust for signer keys")
                .long_about(None),
            Self::Rehearse => cmd
                .about("Rehearse integrating several candidates without changing anything")
                .long_about(None)
                .hide(true),
            Self::Bisect => cmd
                .about("Binary-search revision history to isolate a regression without recording operations")
                .long_about(None),
            Self::Workspace => cmd
                .about("Add, list, forget, or update linked workspaces sharing this repository")
                .long_about(None),
            Self::Completions => cmd
                .about("Generate shell completion scripts for bash, zsh, fish, or powershell")
                .long_about(None),
            Self::Bugreport => cmd
                .about("Generate a sanitized diagnostic bundle for bug reports (read-only)")
                .long_about(None),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StageOneMatch {
    top: TopCommand,
    child: Option<NestedChild>,
}

#[cfg(test)]
impl StageOneMatch {
    pub(super) fn top(self) -> TopCommand {
        self.top
    }

    pub(super) fn child(self) -> Option<NestedChild> {
        self.child
    }
}

fn is_hyphen_prefixed(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().first() == Some(&b'-')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeadingScan {
    Token(usize),
    HelpFlag,
    EndOfArgs,
    Fallback,
}

/// Scan leading global flags starting at `idx`, classifying what immediately
/// follows them so both stage-one dispatch and shallow top-level help share
/// the exact same global-flag rules.
fn scan_leading_global_flags(args: &[OsString], mut idx: usize) -> LeadingScan {
    while let Some(arg) = args.get(idx) {
        let Some(text) = arg.to_str() else {
            return LeadingScan::Fallback;
        };
        if text == "-h" || text == "--help" {
            return LeadingScan::HelpFlag;
        }
        if text == "--" || text == "-V" || text == "--version" {
            return LeadingScan::Fallback;
        }
        if matches!(
            text,
            "--no-pager" | "--json" | "-q" | "--quiet" | "-v" | "--verbose"
        ) {
            idx = idx.saturating_add(1);
            continue;
        }
        if matches!(
            text,
            "-C" | "-R" | "--repository" | "--color" | "--time" | "--lock-timeout"
        ) {
            let Some(next) = args.get(idx.saturating_add(1)) else {
                return LeadingScan::Fallback;
            };
            if is_hyphen_prefixed(next) {
                return LeadingScan::Fallback;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text
            .strip_prefix("--repository=")
            .or_else(|| text.strip_prefix("--color="))
            .or_else(|| text.strip_prefix("--time="))
            .or_else(|| text.strip_prefix("--lock-timeout="))
        {
            let _ = rest;
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-C").or_else(|| text.strip_prefix("-R"))
            && !rest.is_empty()
        {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return LeadingScan::Fallback;
        }
        return LeadingScan::Token(idx);
    }
    LeadingScan::EndOfArgs
}

/// Skip leading global flags starting at `idx`, returning the index of the
/// first non-flag token if all skipped flags are well-formed known global
/// flags, or `None` to fall back to a broader parser.
fn skip_global_flags(args: &[OsString], idx: usize) -> Option<usize> {
    match scan_leading_global_flags(args, idx) {
        LeadingScan::Token(token_idx) => Some(token_idx),
        LeadingScan::HelpFlag | LeadingScan::EndOfArgs | LeadingScan::Fallback => None,
    }
}

pub(super) fn is_top_level_help_request(args: &[OsString]) -> bool {
    if args.len() <= 1 {
        return true;
    }
    match scan_leading_global_flags(args, 1) {
        LeadingScan::HelpFlag => true,
        LeadingScan::Token(idx) => {
            args.get(idx).and_then(|arg| arg.to_str()) == Some("help")
                && idx.saturating_add(1) == args.len()
        }
        LeadingScan::EndOfArgs | LeadingScan::Fallback => false,
    }
}

fn has_help_flag_before_separator(args: &[OsString]) -> bool {
    for arg in args {
        if arg == OsStr::new("--") {
            return false;
        }
        if arg == OsStr::new("-h") || arg == OsStr::new("--help") {
            return true;
        }
    }
    false
}

pub(super) fn scan_stage_one(args: &[OsString]) -> Option<StageOneMatch> {
    let top_idx = skip_global_flags(args, 1)?;
    let top_name = args.get(top_idx)?.to_str()?;
    let top = TopCommand::from_name(top_name)?;

    if !top.has_subcommands() {
        return Some(StageOneMatch { top, child: None });
    }

    let after_top = args.get(top_idx.saturating_add(1)..).unwrap_or_default();
    if has_help_flag_before_separator(after_top) {
        return Some(StageOneMatch { top, child: None });
    }

    let child_idx = if top == TopCommand::Agent {
        Some(top_idx.saturating_add(1))
    } else {
        skip_global_flags(args, top_idx.saturating_add(1))
    };
    let child = child_idx
        .and_then(|idx| args.get(idx))
        .and_then(|arg| arg.to_str())
        .and_then(|child_name| NestedChild::from_group_and_name(top, child_name));

    Some(StageOneMatch { top, child })
}

fn build_top_subcommand(top: TopCommand, child: Option<NestedChild>) -> ClapCommand {
    let base = ClapCommand::new(top.cli_name());
    let cmd = if let Some(nested) = child {
        base.subcommand_required(true)
            .arg_required_else_help(true)
            .disable_help_subcommand(true)
            .subcommand(nested.build_command())
    } else {
        match top {
            TopCommand::Init => InitArgs::augment_args(base),
            TopCommand::Clone => CloneArgs::augment_args(base),
            TopCommand::Pull => PullArgs::augment_args(base),
            TopCommand::Status => StatusArgs::augment_args(base),
            TopCommand::Diff => DiffArgs::augment_args(base),
            TopCommand::Show => ShowArgs::augment_args(base),
            TopCommand::RangeDiff => RangeDiffArgs::augment_args(base),
            TopCommand::Save => SaveArgs::augment_args(base),
            TopCommand::Branch => BranchArgs::augment_args(base),
            TopCommand::Switch => SwitchArgs::augment_args(base),
            TopCommand::Stash => StashArgs::augment_args(base),
            TopCommand::Describe => DescribeArgs::augment_args(base),
            TopCommand::Squash => SquashArgs::augment_args(base),
            TopCommand::Split => SplitArgs::augment_args(base),
            TopCommand::Abandon => AbandonArgs::augment_args(base),
            TopCommand::Rebase => RebaseArgs::augment_args(base),
            TopCommand::Merge => MergeArgs::augment_args(base),
            TopCommand::Duplicate => DuplicateArgs::augment_args(base),
            TopCommand::Resolve => ResolveArgs::augment_args(base),
            TopCommand::Restore => RestoreArgs::augment_args(base),
            TopCommand::Shelve => ShelveCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Apply => ApplyArgs::augment_args(base),
            TopCommand::Undo => UndoArgs::augment_args(base),
            TopCommand::Redo => RedoArgs::augment_args(base),
            TopCommand::Log => LogArgs::augment_args(base),
            TopCommand::Evolog => EvologArgs::augment_args(base),
            TopCommand::Op => OpCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Who => WhoArgs::augment_args(base),
            TopCommand::Verify => VerifyArgs::augment_args(base),
            TopCommand::Provenance => ProvenanceArgs::augment_args(base),
            TopCommand::Gc => GcArgs::augment_args(base),
            TopCommand::Doctor => DoctorArgs::augment_args(base),
            TopCommand::Config => ConfigCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Proof => ProofCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Version => VersionArgs::augment_args(base),
            TopCommand::Agent => AgentArgs::augment_args(base),
            TopCommand::Hosted => HostedCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Git => GitCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Pr => PrCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::File => FileCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Blame => FileAnnotateArgs::augment_args(base),
            TopCommand::Tag => TagCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Key => KeyCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Rehearse => RehearseCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Bisect => BisectCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Workspace => WorkspaceCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Completions => CompletionsArgs::augment_args(base),
            TopCommand::Bugreport => BugreportArgs::augment_args(base),
        }
    };
    top.apply_about(cmd)
}

pub(super) fn build_shallow_top_level_command() -> ClapCommand {
    let mut root = GlobalArgs::augment_args(ClapCommand::new("ord"))
        .about("Local-first signed, undoable version control with Git colocation, coding-agent attribution, and offline proof verification")
        .long_about(
            "Local-first signed, undoable version control with Git colocation, coding-agent attribution, and offline proof verification.\n\nEarly developer preview: runs locally with no remote server or daemon, contacting the network only for `ord git fetch`, `ord git push`, and `ord rehearse --github`. Every change is recorded as a signed operation, and `ord undo` takes it back.",
        )
        .version(version::CLAP_VERSION)
        .arg_required_else_help(true)
        .subcommand_required(true)
        .after_help(CLI_AFTER_HELP);
    for top in TopCommand::ALL {
        let mut sub = top.apply_about(ClapCommand::new(top.cli_name()));
        if top.is_hidden() {
            sub = sub.hide(true);
        }
        root = root.subcommand(sub);
    }
    with_categorized_help(root)
}

pub(super) fn build_scoped_command(stage_one: StageOneMatch) -> ClapCommand {
    let mut root = ClapCommand::new("ord")
        .version(version::CLAP_VERSION)
        .arg_required_else_help(true)
        .subcommand_required(true);
    let can_disable_help_subcommand = stage_one.child.is_some() || !stage_one.top.has_subcommands();
    if can_disable_help_subcommand {
        root = root.disable_help_subcommand(true);
    }
    let root = GlobalArgs::augment_args(root);
    root.subcommand(build_top_subcommand(stage_one.top, stage_one.child))
}

fn extract_top_command(
    stage_one: StageOneMatch,
    sub_matches: &clap::ArgMatches,
) -> Result<Option<Command>, clap::Error> {
    if let Some(nested) = stage_one.child {
        let Some((_, child_matches)) = sub_matches.subcommand() else {
            return Ok(None);
        };
        return nested.extract(child_matches).map(Some);
    }
    let command = match stage_one.top {
        TopCommand::Init => Command::Init(InitArgs::from_arg_matches(sub_matches)?),
        TopCommand::Clone => Command::Clone(CloneArgs::from_arg_matches(sub_matches)?),
        TopCommand::Pull => Command::Pull(PullArgs::from_arg_matches(sub_matches)?),
        TopCommand::Status => Command::Status(StatusArgs::from_arg_matches(sub_matches)?),
        TopCommand::Diff => Command::Diff(DiffArgs::from_arg_matches(sub_matches)?),
        TopCommand::Show => Command::Show(ShowArgs::from_arg_matches(sub_matches)?),
        TopCommand::RangeDiff => Command::RangeDiff(RangeDiffArgs::from_arg_matches(sub_matches)?),
        TopCommand::Save => Command::Save(SaveArgs::from_arg_matches(sub_matches)?),
        TopCommand::Branch => Command::Branch(BranchArgs::from_arg_matches(sub_matches)?),
        TopCommand::Switch => Command::Switch(SwitchArgs::from_arg_matches(sub_matches)?),
        TopCommand::Stash => Command::Stash(StashArgs::from_arg_matches(sub_matches)?),
        TopCommand::Describe => Command::Describe(DescribeArgs::from_arg_matches(sub_matches)?),
        TopCommand::Squash => Command::Squash(SquashArgs::from_arg_matches(sub_matches)?),
        TopCommand::Split => Command::Split(SplitArgs::from_arg_matches(sub_matches)?),
        TopCommand::Abandon => Command::Abandon(AbandonArgs::from_arg_matches(sub_matches)?),
        TopCommand::Rebase => Command::Rebase(RebaseArgs::from_arg_matches(sub_matches)?),
        TopCommand::Merge => Command::Merge(MergeArgs::from_arg_matches(sub_matches)?),
        TopCommand::Duplicate => Command::Duplicate(DuplicateArgs::from_arg_matches(sub_matches)?),
        TopCommand::Resolve => Command::Resolve(ResolveArgs::from_arg_matches(sub_matches)?),
        TopCommand::Restore => Command::Restore(RestoreArgs::from_arg_matches(sub_matches)?),
        TopCommand::Shelve => Command::Shelve(ShelveCommand::from_arg_matches(sub_matches)?),
        TopCommand::Apply => Command::Apply(ApplyArgs::from_arg_matches(sub_matches)?),
        TopCommand::Undo => Command::Undo(UndoArgs::from_arg_matches(sub_matches)?),
        TopCommand::Redo => Command::Redo(RedoArgs::from_arg_matches(sub_matches)?),
        TopCommand::Log => Command::Log(LogArgs::from_arg_matches(sub_matches)?),
        TopCommand::Evolog => Command::Evolog(EvologArgs::from_arg_matches(sub_matches)?),
        TopCommand::Op => Command::Op(OpCommand::from_arg_matches(sub_matches)?),
        TopCommand::Who => Command::Who(WhoArgs::from_arg_matches(sub_matches)?),
        TopCommand::Verify => Command::Verify(VerifyArgs::from_arg_matches(sub_matches)?),
        TopCommand::Provenance => {
            Command::Provenance(ProvenanceArgs::from_arg_matches(sub_matches)?)
        }
        TopCommand::Gc => Command::Gc(GcArgs::from_arg_matches(sub_matches)?),
        TopCommand::Doctor => Command::Doctor(DoctorArgs::from_arg_matches(sub_matches)?),
        TopCommand::Config => Command::Config(ConfigCommand::from_arg_matches(sub_matches)?),
        TopCommand::Proof => Command::Proof(ProofCommand::from_arg_matches(sub_matches)?),
        TopCommand::Version => Command::Version(VersionArgs::from_arg_matches(sub_matches)?),
        TopCommand::Agent => Command::Agent(AgentArgs::from_arg_matches(sub_matches)?),
        TopCommand::Hosted => {
            Command::Hosted(Box::new(HostedCommand::from_arg_matches(sub_matches)?))
        }
        TopCommand::Git => Command::Git(GitCommand::from_arg_matches(sub_matches)?),
        TopCommand::Pr => Command::Pr(PrCommand::from_arg_matches(sub_matches)?),
        TopCommand::File => Command::File(FileCommand::from_arg_matches(sub_matches)?),
        TopCommand::Blame => Command::Blame(FileAnnotateArgs::from_arg_matches(sub_matches)?),
        TopCommand::Tag => Command::Tag(TagCommand::from_arg_matches(sub_matches)?),
        TopCommand::Key => Command::Key(KeyCommand::from_arg_matches(sub_matches)?),
        TopCommand::Rehearse => Command::Rehearse(RehearseCommand::from_arg_matches(sub_matches)?),
        TopCommand::Bisect => Command::Bisect(BisectCommand::from_arg_matches(sub_matches)?),
        TopCommand::Workspace => {
            Command::Workspace(WorkspaceCommand::from_arg_matches(sub_matches)?)
        }
        TopCommand::Completions => {
            Command::Completions(CompletionsArgs::from_arg_matches(sub_matches)?)
        }
        TopCommand::Bugreport => Command::Bugreport(BugreportArgs::from_arg_matches(sub_matches)?),
    };
    Ok(Some(command))
}

pub(super) fn targets_proof_verify(args: &[OsString]) -> bool {
    matches!(
        scan_stage_one(args),
        Some(StageOneMatch {
            top: TopCommand::Proof,
            child: Some(NestedChild::ProofVerify),
        })
    )
}

pub(super) fn build_full_command() -> ClapCommand {
    let mut root = GlobalArgs::augment_args(ClapCommand::new("ord"))
        .version(version::CLAP_VERSION)
        .about("Local-first signed, undoable version control with Git colocation, coding-agent attribution, and offline proof verification")
        .long_about(
            "Local-first signed, undoable version control with Git colocation, coding-agent attribution, and offline proof verification.\n\nEarly developer preview: runs locally with no remote server or daemon, contacting the network only for `ord git fetch`, `ord git push`, and `ord rehearse --github`. Every change is recorded as a signed operation, and `ord undo` takes it back.",
        )
        .arg_required_else_help(true)
        .subcommand_required(true)
        .after_help(CLI_AFTER_HELP);
    for top in TopCommand::ALL {
        root = root.subcommand(build_top_subcommand(top, None));
    }
    root
}

pub(super) fn extract_full_cli(matches: &clap::ArgMatches) -> Result<Cli, clap::Error> {
    let global = GlobalArgs::from_arg_matches(matches)?;
    let Some((sub_name, sub_matches)) = matches.subcommand() else {
        return Err(clap::Error::raw(
            clap::error::ErrorKind::MissingSubcommand,
            "missing subcommand",
        ));
    };
    let Some(top) = TopCommand::from_name(sub_name) else {
        return Err(clap::Error::raw(
            clap::error::ErrorKind::InvalidSubcommand,
            format!("unrecognized subcommand '{sub_name}'"),
        ));
    };
    let Some(command) = extract_top_command(StageOneMatch { top, child: None }, sub_matches)?
    else {
        return Err(clap::Error::raw(
            clap::error::ErrorKind::MissingSubcommand,
            "missing subcommand",
        ));
    };
    Ok(Cli { global, command })
}

pub(super) fn parse_cli_from(args: &[OsString]) -> Result<Cli, clap::Error> {
    let clap_color = resolve_clap_color_choice(args);
    if let Some(stage_one) = scan_stage_one(args) {
        let cmd = apply_clap_color(build_scoped_command(stage_one), clap_color);
        let matches = cmd.try_get_matches_from(args)?;
        let global = GlobalArgs::from_arg_matches(&matches)?;
        if let Some((_, sub_matches)) = matches.subcommand()
            && let Some(command) = extract_top_command(stage_one, sub_matches)?
        {
            return Ok(Cli { global, command });
        }
    }
    if is_top_level_help_request(args) {
        let cmd = apply_clap_color(build_shallow_top_level_command(), clap_color);
        let _matches = cmd.try_get_matches_from(args)?;
    }
    let matches =
        apply_clap_color(super::build_cli_command(), clap_color).try_get_matches_from(args)?;
    extract_full_cli(&matches)
}
