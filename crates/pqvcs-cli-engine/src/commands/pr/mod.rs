//! Top-level `ord pr` command: multi-forge pull request and merge request
//! workflows (`list`, `view`, `create`, `review`, `merge`).
//!
//! All network transport and authentication are delegated to `gh` (`ORD_GH`)
//! and `glab` (`ORD_GLAB`) subprocesses through [`crate::forge::ForgeAdapter`].
//! Repository locks are always released before invoking external forge CLIs.

mod proof;
#[doc(hidden)]
pub mod stack;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::builder::TypedValueParser as _;
use clap::{Args, Subcommand};

use self::proof::{append_proof_summary, load_and_verify_proof_for_branch};
use self::stack::{
    branch_revision_and_description, collect_ordered_stack, git_rev_parse_head, split_description,
};
use super::git_remotes::{collect_stack_branches, current_attached_branch, resolve_remote_trunk};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::forge::remote::{resolve_explicit_target, resolve_from_git, ForgeOverrides};
use crate::forge::{
    adapter_for, validate_branch_name, validate_list_state, validate_pr_number,
    ChangeRequestSummary, CreateChangeRequest, ForgeKind, ForgeTarget, MergeMethod,
    MergeRequestOptions, PlannedForgeOp, ReviewAction, ReviewRequest,
};
use crate::git::binary::Git;
use crate::json::{self, Json};
use crate::repo::LockMode;

const DEFAULT_LIST_LIMIT: usize = 30;
const MAX_LIST_LIMIT: usize = 1000;

/// Subcommands of `ord pr`.
#[derive(Debug, Subcommand)]
pub enum PrCommand {
    /// List pull requests or merge requests on the detected forge.
    List(PrListArgs),
    /// View metadata and diff for a pull request or merge request.
    View(PrViewArgs),
    /// Create a single or stacked pull request / merge request.
    Create(PrCreateArgs),
    /// Submit a review (approve, comment, or request changes) on a request.
    Review(PrReviewArgs),
    /// Merge a pull request or merge request.
    Merge(PrMergeArgs),
}

/// Shared forge override flags for self-hosted GitHub Enterprise / GitLab instances.
#[derive(Debug, Clone, Default, Args)]
pub struct ForgeOverrideArgs {
    /// Override the detected forge (`github` or `gitlab`).
    #[arg(long, value_enum)]
    pub forge: Option<ForgeKind>,
    /// Override the Git remote used to detect the forge repository.
    #[arg(long, value_name = "REMOTE")]
    pub remote: Option<String>,
    /// Override the forge repository (`OWNER/REPO`, `GROUP/SUB/PROJECT`, or `HOST/OWNER/REPO`).
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
}

impl ForgeOverrideArgs {
    /// Converts CLI override flags into [`ForgeOverrides`].
    pub fn to_overrides(&self) -> ForgeOverrides {
        ForgeOverrides {
            forge: self.forge,
            remote: self.remote.clone(),
            repo: self.repo.clone(),
        }
    }
}

/// Arguments of `ord pr list`.
#[derive(Debug, Args)]
pub struct PrListArgs {
    /// Filter by request state (`open`, `closed`, `merged`, `all`).
    #[arg(long, default_value = "open", value_name = "STATE")]
    pub state: String,
    /// Maximum number of requests to list (default 30, maximum 1000).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_LIST_LIMIT,
        value_parser = clap::value_parser!(u16).range(1..=1000).map(usize::from)
    )]
    pub limit: usize,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr view`.
#[derive(Debug, Args)]
pub struct PrViewArgs {
    /// Pull request or merge request number.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// Show only metadata without fetching the unified diff.
    #[arg(long)]
    pub no_diff: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr create`.
#[derive(Debug, Args)]
pub struct PrCreateArgs {
    /// Request title (defaults to the revision description first line or branch name).
    #[arg(short = 't', long, value_name = "TITLE")]
    pub title: Option<String>,
    /// Request description body.
    #[arg(short = 'b', long, value_name = "BODY")]
    pub body: Option<String>,
    /// Target / base branch (defaults to remote trunk, or parent branch under `--stack`).
    #[arg(long, value_name = "BRANCH")]
    pub base: Option<String>,
    /// Source / head branch (defaults to the current Git branch; conflicts with `--stack`).
    #[arg(long, value_name = "BRANCH", conflicts_with = "stack")]
    pub head: Option<String>,
    /// Open or update linked requests for the entire local branch stack in topological order.
    #[arg(long)]
    pub stack: bool,
    /// Push unpushed branch(es) to the remote before opening requests.
    #[arg(long)]
    pub push: bool,
    /// Open the request(s) as draft.
    #[arg(long)]
    pub draft: bool,
    /// Attach a verified `.ocp` proof receipt summary and digest to the request description.
    #[arg(long)]
    pub attach_proof: bool,
    /// Explicit path to an `.ocp` proof bundle (implies `--attach-proof`).
    #[arg(long, value_name = "PATH")]
    pub proof: Option<PathBuf>,
    /// Print the planned forge operations without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr review`.
#[derive(Debug, Args)]
pub struct PrReviewArgs {
    /// Pull request or merge request number.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// Approve the request.
    #[arg(long, conflicts_with = "request_changes")]
    pub approve: bool,
    /// Request changes on the request.
    #[arg(long, conflicts_with = "approve")]
    pub request_changes: bool,
    /// Leave a review comment without approving or requesting changes.
    #[arg(long, conflicts_with_all = ["approve", "request_changes"])]
    pub comment: bool,
    /// Review comment body.
    #[arg(short = 'b', long, value_name = "TEXT")]
    pub body: Option<String>,
    /// Print the planned forge command without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr merge`.
#[derive(Debug, Args)]
pub struct PrMergeArgs {
    /// Pull request or merge request number.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// Create a merge commit (default).
    #[arg(long, conflicts_with_all = ["squash", "rebase"])]
    pub merge: bool,
    /// Squash commits when merging.
    #[arg(long, conflicts_with_all = ["merge", "rebase"])]
    pub squash: bool,
    /// Rebase commits when merging.
    #[arg(long, conflicts_with_all = ["merge", "squash"])]
    pub rebase: bool,
    /// Delete the source/head branch after merging.
    #[arg(long)]
    pub delete_branch: bool,
    /// Enable auto-merge once checks pass.
    #[arg(long)]
    pub auto: bool,
    /// Print the planned forge command without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Dispatches an `ord pr` subcommand.
pub fn pr(command: &PrCommand, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    match command {
        PrCommand::List(args) => list(args, ctx),
        PrCommand::View(args) => view(args, ctx),
        PrCommand::Create(args) => create(args, ctx),
        PrCommand::Review(args) => review(args, ctx),
        PrCommand::Merge(args) => merge(args, ctx),
    }
}

/// Resolves a [`ForgeTarget`] from explicit overrides or the colocated Git remote,
/// releasing any Ordinality repository lock before returning.
pub fn resolve_target_releasing_lock(
    ctx: &RunContext,
    overrides: &ForgeOverrides,
) -> Result<(ForgeTarget, Option<String>), CliError> {
    if let Some(target) = resolve_explicit_target(overrides)? {
        return Ok((target, overrides.remote.clone()));
    }
    let repo = ctx.open_repo(LockMode::Read)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::Forge(
            "repository is not colocated with Git; pass --forge and --repo explicitly or run 'ord git colocate'"
                .to_owned(),
        ));
    }
    let git = Git::find(repo.root()).map_err(|reason| CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let resolved = resolve_from_git(&git, overrides)?;
    drop(repo);
    Ok(resolved)
}

fn list(args: &PrListArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_list_state(&args.state)?;
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let limit = args.limit.clamp(1, MAX_LIST_LIMIT);
    let items = adapter.list(&target, &args.state, limit)?;

    if ctx.is_json() {
        let requests = items.iter().map(summary_to_json).collect::<Vec<_>>();
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("state", Json::text(&args.state)),
            ("requests", Json::Array(requests)),
        ]);
        ctx.print_stdout(&json::success("pr list", data))
    } else {
        let mut out = String::new();
        if items.is_empty() {
            let _ = writeln!(
                out,
                "No {} {}s found in {}.",
                args.state,
                target.kind.short_label(),
                target.repo_arg()
            );
        } else {
            for item in &items {
                let title = escape(item.title.as_bytes());
                let refs = if !item.base_ref.is_empty() && !item.head_ref.is_empty() {
                    format!(" ({} <- {})", item.base_ref, item.head_ref)
                } else if !item.head_ref.is_empty() {
                    format!(" ({})", item.head_ref)
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "{} #{:<5} [{}] {title}{refs}",
                    target.kind.short_label(),
                    item.number,
                    item.state
                );
            }
        }
        ctx.print_human(&out)
    }
}

fn view(args: &PrViewArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_pr_number(args.number)?;
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let item = adapter.view(&target, args.number)?;
    let diff = if args.no_diff {
        None
    } else {
        Some(adapter.diff(&target, args.number)?)
    };

    if ctx.is_json() {
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(item.number)),
            ("title", Json::text(&item.title)),
            ("state", Json::text(&item.state)),
            ("author", Json::text(&item.author)),
            ("base_ref", Json::text(&item.base_ref)),
            ("head_ref", Json::text(&item.head_ref)),
            ("head_oid", Json::text(&item.head_oid)),
            ("url", Json::text(&item.url)),
            ("body", Json::text(&item.body)),
            ("draft", Json::Bool(item.is_draft)),
            ("diff", diff.as_deref().map_or(Json::Null, Json::text)),
        ]);
        ctx.print_stdout(&json::success("pr view", data))
    } else {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} #{}: {}",
            target.kind.short_label(),
            item.number,
            escape(item.title.as_bytes())
        );
        let _ = writeln!(out, "Forge:  {}", target.kind.as_str());
        let _ = writeln!(out, "Repo:   {}", target.repo_arg());
        let _ = writeln!(out, "State:  {}", item.state);
        if !item.author.is_empty() {
            let _ = writeln!(out, "Author: {}", escape(item.author.as_bytes()));
        }
        let _ = writeln!(out, "Refs:   {} <- {}", item.base_ref, item.head_ref);
        if !item.head_oid.is_empty() {
            let _ = writeln!(out, "Head:   {}", item.head_oid);
        }
        if !item.url.is_empty() {
            let _ = writeln!(out, "URL:    {}", escape(item.url.as_bytes()));
        }
        if !item.body.trim().is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", item.body.trim_end());
        }
        if let Some(ref patch) = diff
            && !patch.is_empty()
        {
            let _ = writeln!(out);
            out.push_str(patch);
            if !patch.ends_with('\n') {
                out.push('\n');
            }
        }
        ctx.print_human(&out)
    }
}

/// One planned branch item in a single or stacked `ord pr create`.
#[derive(Debug, Clone)]
struct PlannedBranchRequest {
    request: CreateChangeRequest,
    proof_digest: Option<String>,
}

/// Result of executing or planning one branch request in `ord pr create`.
#[derive(Debug, Clone)]
struct CreateOutcome {
    action: &'static str,
    number: u64,
    head_ref: String,
    base_ref: String,
    title: String,
    url: String,
    draft: bool,
    proof_digest: Option<String>,
    command: Option<Vec<String>>,
}

fn create(args: &PrCreateArgs, ctx: &RunContext) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();
    let attach_proof = args.attach_proof || args.proof.is_some();
    let explicit_proof_path = args.proof.as_deref().map(|p| ctx.resolve_external(p));

    // Phase 1: open repository under LockMode::Read, gather all local metadata
    // (target, trunk, stack order, descriptions, unpushed branches, verified
    // .ocp proof summaries), and drop the lock before any network / forge CLI.
    let repo = ctx.open_repo(LockMode::Read)?;
    let repo_root = repo.root().to_path_buf();
    let colocated = crate::git::colocate::is_colocated(&repo);
    if !colocated {
        return Err(CliError::NotColocated);
    }
    let git = Git::find(&repo_root).map_err(|reason| CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let (target, remote_opt) = resolve_from_git(&git, &overrides)?;
    let remote = remote_opt.unwrap_or_else(|| "origin".to_owned());
    let idx = super::open_index_read_only(&repo)?;
    let trunk = match args.base.as_deref() {
        Some(base) => {
            validate_branch_name(base)?;
            base.to_owned()
        }
        None => resolve_remote_trunk(&git, &remote).unwrap_or_else(|| "main".to_owned()),
    };

    let mut planned = Vec::new();
    let mut push_branches = Vec::new();

    if args.stack {
        let stack = collect_ordered_stack(&repo, &idx, &git, &remote, &trunk)?;
        if stack.is_empty() {
            return Err(CliError::Forge(
                "no local stack branches found ahead of trunk; create a branch and save changes first"
                    .to_owned(),
            ));
        }
        if args.push {
            push_branches = collect_stack_branches(&repo, &idx, &git, &remote, false)?;
        }
        for entry in stack {
            validate_branch_name(&entry.head_ref)?;
            validate_branch_name(&entry.base_ref)?;
            let (default_title, default_body) =
                split_description(&entry.description, &entry.head_ref);
            let title = if planned.is_empty() {
                args.title.clone().unwrap_or(default_title)
            } else {
                default_title
            };
            let mut body = args.body.clone().unwrap_or(default_body);
            let proof_digest = if attach_proof {
                let summary = load_and_verify_proof_for_branch(
                    &repo_root,
                    &entry.head_ref,
                    Some(&entry.revision),
                    entry.git_head.as_deref(),
                    explicit_proof_path.as_deref(),
                )?;
                append_proof_summary(&mut body, &summary);
                Some(summary.proof_digest)
            } else {
                None
            };
            planned.push(PlannedBranchRequest {
                request: CreateChangeRequest {
                    title,
                    body,
                    base_ref: entry.base_ref,
                    head_ref: entry.head_ref,
                    draft: args.draft,
                },
                proof_digest,
            });
        }
    } else {
        let head_ref = match args.head.as_deref() {
            Some(head) => head.to_owned(),
            None => current_attached_branch(&git).ok_or_else(|| {
                CliError::Forge(
                    "HEAD is detached; switch to a branch or pass --head <BRANCH>".to_owned(),
                )
            })?,
        };
        validate_branch_name(&head_ref)?;
        validate_branch_name(&trunk)?;
        if head_ref == trunk {
            return Err(CliError::Forge(format!(
                "head branch '{head_ref}' matches base branch '{trunk}'; switch to a feature branch or pass --base"
            )));
        }
        if args.push {
            push_branches.push(head_ref.clone());
        }
        let (rev_opt, desc) = branch_revision_and_description(&repo, &idx, &head_ref)?;
        let git_head = git_rev_parse_head(&git, &head_ref);
        let (default_title, default_body) = split_description(&desc, &head_ref);
        let title = args.title.clone().unwrap_or(default_title);
        let mut body = args.body.clone().unwrap_or(default_body);
        let proof_digest = if attach_proof {
            let summary = load_and_verify_proof_for_branch(
                &repo_root,
                &head_ref,
                rev_opt.as_ref(),
                git_head.as_deref(),
                explicit_proof_path.as_deref(),
            )?;
            append_proof_summary(&mut body, &summary);
            Some(summary.proof_digest)
        } else {
            None
        };
        planned.push(PlannedBranchRequest {
            request: CreateChangeRequest {
                title,
                body,
                base_ref: trunk,
                head_ref,
                draft: args.draft,
            },
            proof_digest,
        });
    }

    // Release the Ordinality repository lock before invoking external Git or forge CLIs.
    drop(idx);
    drop(repo);

    let adapter = adapter_for(target.kind);

    if args.dry_run {
        let outcomes: Vec<CreateOutcome> = planned
            .iter()
            .map(|item| {
                let command = adapter.plan_command(&target, PlannedForgeOp::Create(&item.request));
                CreateOutcome {
                    action: "would-create",
                    number: 0,
                    head_ref: item.request.head_ref.clone(),
                    base_ref: item.request.base_ref.clone(),
                    title: item.request.title.clone(),
                    url: String::new(),
                    draft: item.request.draft,
                    proof_digest: item.proof_digest.clone(),
                    command: Some(command),
                }
            })
            .collect();
        return render_create_output(
            ctx,
            &target,
            true,
            args.stack,
            &push_branches,
            &outcomes,
            ctx.is_json(),
        );
    }

    // Optional push of unpushed branches before opening requests.
    if args.push && !push_branches.is_empty() {
        let mut git_args: Vec<&OsStr> = vec![OsStr::new("push"), OsStr::new("--force-with-lease")];
        git_args.push(OsStr::new(remote.as_str()));
        for branch in &push_branches {
            git_args.push(OsStr::new(branch.as_str()));
        }
        let _ = git.run(&git_args, b"")?;
    }

    // For `--stack`, inspect existing open requests once so already-open stack
    // branches can have their base branch updated instead of failing on duplicate creation.
    let existing_by_head: BTreeMap<String, ChangeRequestSummary> = if args.stack {
        adapter
            .list(&target, "open", 100)?
            .into_iter()
            .map(|item| (item.head_ref.clone(), item))
            .collect()
    } else {
        BTreeMap::new()
    };

    let mut outcomes = Vec::with_capacity(planned.len());
    for item in planned {
        if let Some(existing) = existing_by_head.get(&item.request.head_ref) {
            if existing.base_ref != item.request.base_ref {
                let updated =
                    adapter.update_base(&target, existing.number, &item.request.base_ref)?;
                let url = if updated.url.is_empty() {
                    existing.url.clone()
                } else {
                    updated.url
                };
                outcomes.push(CreateOutcome {
                    action: "updated",
                    number: existing.number,
                    head_ref: item.request.head_ref,
                    base_ref: item.request.base_ref,
                    title: if existing.title.is_empty() {
                        item.request.title
                    } else {
                        existing.title.clone()
                    },
                    url,
                    draft: item.request.draft,
                    proof_digest: item.proof_digest,
                    command: None,
                });
            } else {
                outcomes.push(CreateOutcome {
                    action: "unchanged",
                    number: existing.number,
                    head_ref: item.request.head_ref,
                    base_ref: item.request.base_ref,
                    title: if existing.title.is_empty() {
                        item.request.title
                    } else {
                        existing.title.clone()
                    },
                    url: existing.url.clone(),
                    draft: item.request.draft,
                    proof_digest: item.proof_digest,
                    command: None,
                });
            }
        } else {
            let created = adapter.create(&target, &item.request)?;
            outcomes.push(CreateOutcome {
                action: "created",
                number: created.number,
                head_ref: item.request.head_ref,
                base_ref: item.request.base_ref,
                title: item.request.title,
                url: created.url,
                draft: item.request.draft,
                proof_digest: item.proof_digest,
                command: None,
            });
        }
    }

    render_create_output(
        ctx,
        &target,
        false,
        args.stack,
        &push_branches,
        &outcomes,
        ctx.is_json(),
    )
}

fn render_create_output(
    ctx: &RunContext,
    target: &ForgeTarget,
    dry_run: bool,
    stack: bool,
    pushed: &[String],
    outcomes: &[CreateOutcome],
    as_json: bool,
) -> Result<(), CliError> {
    if as_json {
        let requests = outcomes
            .iter()
            .map(|o| {
                let mut fields = vec![
                    ("action", Json::text(o.action)),
                    ("number", Json::Number(o.number)),
                    ("head_ref", Json::text(&o.head_ref)),
                    ("base_ref", Json::text(&o.base_ref)),
                    ("title", Json::text(&o.title)),
                    ("url", Json::text(&o.url)),
                    ("draft", Json::Bool(o.draft)),
                    (
                        "proof_digest",
                        o.proof_digest.as_deref().map_or(Json::Null, Json::text),
                    ),
                ];
                if let Some(cmd) = &o.command {
                    fields.push(("command", Json::Array(cmd.iter().map(Json::text).collect())));
                }
                Json::Object(fields)
            })
            .collect();
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("dry_run", Json::Bool(dry_run)),
            ("stack", Json::Bool(stack)),
            (
                "pushed_branches",
                Json::Array(pushed.iter().map(Json::text).collect()),
            ),
            ("requests", Json::Array(requests)),
        ]);
        ctx.print_stdout(&json::success("pr create", data))
    } else {
        let mut out = String::new();
        if dry_run && !pushed.is_empty() {
            let _ = writeln!(out, "Would push branches: {}", pushed.join(", "));
        }
        for o in outcomes {
            if dry_run {
                let _ = writeln!(
                    out,
                    "Would create {} for {} -> {}: {}",
                    target.kind.short_label(),
                    o.head_ref,
                    o.base_ref,
                    escape(o.title.as_bytes())
                );
                if let Some(digest) = &o.proof_digest {
                    let _ = writeln!(out, "  proof: {digest}");
                }
                if let Some(cmd) = &o.command {
                    let _ = writeln!(out, "  command: {}", cmd.join(" "));
                }
            } else {
                let num_part = if o.number > 0 {
                    format!(" #{}", o.number)
                } else {
                    String::new()
                };
                let url_part = if o.url.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", o.url)
                };
                let _ = writeln!(
                    out,
                    "{} {}{num_part}: {} -> {}{url_part}",
                    o.action,
                    target.kind.short_label(),
                    o.head_ref,
                    o.base_ref
                );
                if let Some(digest) = &o.proof_digest {
                    let _ = writeln!(out, "  proof: {digest}");
                }
            }
        }
        ctx.print_human(&out)
    }
}

fn review(args: &PrReviewArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_pr_number(args.number)?;
    let action = if args.approve {
        ReviewAction::Approve
    } else if args.request_changes {
        ReviewAction::RequestChanges
    } else if args.comment || args.body.as_deref().is_some_and(|b| !b.is_empty()) {
        ReviewAction::Comment
    } else {
        return Err(CliError::Forge(
            "specify one of --approve, --request-changes, --comment, or --body <TEXT>".to_owned(),
        ));
    };
    if action == ReviewAction::Comment && args.body.as_deref().is_none_or(|b| b.trim().is_empty()) {
        return Err(CliError::Forge(
            "--comment requires a non-empty --body <TEXT>".to_owned(),
        ));
    }

    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let request = ReviewRequest {
        number: args.number,
        action,
        body: args.body.clone(),
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Review(&request));

    if !args.dry_run {
        adapter.review(&target, &request)?;
    }

    if ctx.is_json() {
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(args.number)),
            ("action", Json::text(action.as_str())),
            ("dry_run", Json::Bool(args.dry_run)),
        ];
        if args.dry_run {
            fields.push((
                "command",
                Json::Array(planned_cmd.iter().map(Json::text).collect()),
            ));
        }
        ctx.print_stdout(&json::success("pr review", Json::Object(fields)))
    } else if args.dry_run {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Would review {} #{} ({}) in {}.",
            target.kind.short_label(),
            args.number,
            action.as_str(),
            target.repo_arg()
        );
        let _ = writeln!(out, "  command: {}", planned_cmd.join(" "));
        ctx.print_human(&out)
    } else {
        ctx.print_human(&format!(
            "Reviewed {} #{} ({}) in {}.\n",
            target.kind.short_label(),
            args.number,
            action.as_str(),
            target.repo_arg()
        ))
    }
}

fn merge(args: &PrMergeArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_pr_number(args.number)?;
    let method = if args.squash {
        MergeMethod::Squash
    } else if args.rebase {
        MergeMethod::Rebase
    } else {
        MergeMethod::Merge
    };

    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let options = MergeRequestOptions {
        number: args.number,
        method,
        delete_branch: args.delete_branch,
        auto: args.auto,
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Merge(&options));

    if !args.dry_run {
        adapter.merge(&target, &options)?;
    }

    if ctx.is_json() {
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(args.number)),
            ("method", Json::text(method.as_str())),
            ("delete_branch", Json::Bool(args.delete_branch)),
            ("auto", Json::Bool(args.auto)),
            ("dry_run", Json::Bool(args.dry_run)),
        ];
        if args.dry_run {
            fields.push((
                "command",
                Json::Array(planned_cmd.iter().map(Json::text).collect()),
            ));
        }
        ctx.print_stdout(&json::success("pr merge", Json::Object(fields)))
    } else if args.dry_run {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Would merge {} #{} ({}) in {}.",
            target.kind.short_label(),
            args.number,
            method.as_str(),
            target.repo_arg()
        );
        let _ = writeln!(out, "  command: {}", planned_cmd.join(" "));
        ctx.print_human(&out)
    } else {
        ctx.print_human(&format!(
            "Merged {} #{} ({}) in {}.\n",
            target.kind.short_label(),
            args.number,
            method.as_str(),
            target.repo_arg()
        ))
    }
}

fn summary_to_json(item: &ChangeRequestSummary) -> Json {
    Json::Object(vec![
        ("number", Json::Number(item.number)),
        ("title", Json::text(&item.title)),
        ("state", Json::text(&item.state)),
        ("author", Json::text(&item.author)),
        ("base_ref", Json::text(&item.base_ref)),
        ("head_ref", Json::text(&item.head_ref)),
        ("head_oid", Json::text(&item.head_oid)),
        ("url", Json::text(&item.url)),
    ])
}
