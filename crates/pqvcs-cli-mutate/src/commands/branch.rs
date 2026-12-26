//! `ord branch {list, set, delete}`: local named branches stored in `View`
//! and synced with colocated Git `refs/heads/*`.

use std::fmt::Write as _;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::integrate::after_snapshot;
use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::refs::valid_ref_name;
use crate::head::{self, LocalHead};
use crate::helpers::load_view;
use crate::json::{self, Json};
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;

/// Top-level arguments of `ord branch` (and `ord bookmark`).
#[derive(Debug, Args)]
pub struct BranchArgs {
    /// Branch subcommand (defaults to `list` when omitted).
    #[command(subcommand)]
    pub subcommand: Option<BranchCommand>,
}

/// Subcommands of `ord branch`.
#[derive(Debug, Subcommand)]
pub enum BranchCommand {
    /// List local branches in the current view.
    List(BranchListArgs),
    /// Create a new local branch pointing to a saved revision.
    Create(BranchCreateArgs),
    /// Create or move a local branch pointing to a saved revision.
    Set(BranchSetArgs),
    /// Delete a local branch from the current view.
    Delete(BranchDeleteArgs),
}

/// Arguments of `ord branch list`.
#[derive(Debug, Args)]
pub struct BranchListArgs {}

/// Arguments of `ord branch create`.
#[derive(Debug, Args)]
pub struct BranchCreateArgs {
    /// Branch name (must be a valid Git branch ref name).
    pub name: String,
    /// Target revision (defaults to `@-`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
}

/// Arguments of `ord branch set`.
#[derive(Debug, Args)]
pub struct BranchSetArgs {
    /// Branch name (must be a valid Git branch ref name).
    pub name: String,
    /// Target revision (defaults to `@-`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Move an existing branch with the same name.
    #[arg(short = 'f', long)]
    pub force: bool,
}

/// Arguments of `ord branch delete`.
#[derive(Debug, Args)]
pub struct BranchDeleteArgs {
    /// Name of the branch to delete.
    pub name: String,
    /// Allow deleting the currently active branch (detaches local HEAD).
    #[arg(short = 'f', long)]
    pub force: bool,
}

/// Dispatches an `ord branch` invocation.
pub fn branch(args: &BranchArgs, ctx: &RunContext) -> Result<(), CliError> {
    match &args.subcommand {
        None => list(&BranchListArgs {}, ctx),
        Some(BranchCommand::List(list_args)) => list(list_args, ctx),
        Some(BranchCommand::Create(create_args)) => set_branch(
            &create_args.name,
            create_args.revision.as_deref(),
            false,
            "branch create",
            ctx,
        ),
        Some(BranchCommand::Set(set_args)) => set_branch(
            &set_args.name,
            set_args.revision.as_deref(),
            set_args.force,
            "branch set",
            ctx,
        ),
        Some(BranchCommand::Delete(del_args)) => delete(del_args, ctx),
    }
}

/// Returns `true` when two branch names collide as a directory/file prefix
/// (for example `feat` and `feat/a`), which Git's ref namespace forbids.
pub(crate) fn branch_path_collides(a: &[u8], b: &[u8]) -> bool {
    (a.starts_with(b) && a.get(b.len()) == Some(&b'/'))
        || (b.starts_with(a) && b.get(a.len()) == Some(&b'/'))
}

/// Finds an existing branch in `branches` whose name has a path-prefix
/// collision with `candidate`.
pub(crate) fn find_branch_conflict<'a>(
    branches: &'a [(Vec<u8>, ObjectId)],
    candidate: &[u8],
) -> Option<&'a [u8]> {
    branches
        .iter()
        .find(|(existing, _)| branch_path_collides(existing.as_slice(), candidate))
        .map(|(existing, _)| existing.as_slice())
}

/// Validates a local branch name against Git ref rules.
pub(crate) fn validate_branch_name(name: &str) -> Result<(), CliError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.first() == Some(&b'-') || bytes == b"HEAD" || bytes == b"@" {
        return Err(CliError::Branch(format!(
            "invalid branch name '{}'",
            escape(bytes)
        )));
    }
    let full_ref = [b"refs/heads/", bytes].concat();
    if !valid_ref_name(&full_ref) {
        return Err(CliError::Branch(format!(
            "invalid branch name '{}': must be a valid Git ref name",
            escape(bytes)
        )));
    }
    Ok(())
}

/// Resolves the currently active attached branch name, if any.
///
/// Prefers `.ord/head` when present; otherwise falls back to the latest
/// colocated Git sync point (in colocated repos) or `main` when `main` matches
/// the working copy's first parent (in standalone repos).
pub(crate) fn effective_active_branch(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
) -> Result<Option<Vec<u8>>, CliError> {
    if let Some(local_head) = head::read(repo)? {
        return Ok(match local_head {
            LocalHead::Attached(name) if view.branch(&name).is_some() => Some(name),
            LocalHead::Attached(_) | LocalHead::Detached => None,
        });
    }
    if crate::git::colocate::is_colocated(repo)
        && let Some(sync_id) = idx.git_syncs().last()
    {
        let sync = GitSyncRecord::decode(&store.get(sync_id)?).map_err(KernelError::from)?;
        if let HeadState::Attached(ref_name) = sync.head
            && let Some(branch) = ref_name.strip_prefix(b"refs/heads/")
            && !branch.is_empty()
            && view.branch(branch).is_some()
        {
            return Ok(Some(branch.to_vec()));
        }
        return Ok(None);
    }
    let wc = load_change(store, repo.workspace_working_copy(view)?)?;
    if !wc.parents.is_empty() && view.branch(b"main") == wc.parents.first() {
        return Ok(Some(b"main".to_vec()));
    }
    Ok(None)
}

fn list(_args: &BranchListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let view = match idx.current_view() {
        Some(view_id) => Some(load_view(repo.store(), view_id)?),
        None => None,
    };
    let active = match &view {
        Some(view) => effective_active_branch(&repo, repo.store(), &idx, view)?,
        None => None,
    };

    if ctx.is_json() {
        let mut items = Vec::new();
        if let Some(view) = &view {
            for (name, rev) in view.branches() {
                let change = load_change(repo.store(), rev)?;
                let is_active = active.as_deref() == Some(name.as_slice());
                items.push(Json::Object(vec![
                    ("name", Json::text(escape(name))),
                    ("revision", Json::text(format_object_id(rev))),
                    ("change_id", Json::text(change.id.render())),
                    ("active", Json::Bool(is_active)),
                ]));
            }
        }
        let head_json = match &active {
            Some(name) => Json::Object(vec![
                ("state", Json::text("attached")),
                ("branch", Json::text(escape(name))),
            ]),
            None => Json::Object(vec![
                ("state", Json::text("detached")),
                ("branch", Json::Null),
            ]),
        };
        let body = json::success(
            "branch list",
            Json::Object(vec![("head", head_json), ("branches", Json::Array(items))]),
        );
        return write_stdout(ctx, &body);
    }

    let mut out = String::new();
    if let Some(view) = &view {
        for (name, rev) in view.branches() {
            let change = load_change(repo.store(), rev)?;
            let marker = if active.as_deref() == Some(name.as_slice()) {
                "* "
            } else {
                "  "
            };
            let _ = write!(
                out,
                "{}{}  {} {}",
                marker,
                escape(name),
                prefix(&change.id.render(), CHANGE_PREFIX),
                hex_prefix(rev.digest(), HEX_PREFIX),
            );
            if !change.description.is_empty() {
                out.push_str("  ");
                out.push_str(&escape(&change.description));
            }
            out.push('\n');
        }
    }
    write_stdout(ctx, &out)
}

fn set_branch(
    name: &str,
    revision: Option<&str>,
    force: bool,
    json_cmd: &'static str,
    ctx: &RunContext,
) -> Result<(), CliError> {
    validate_branch_name(name)?;

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let (target, target_change, previous, next_view) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "branch requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;

        let rev_expr = revision.unwrap_or("@-");
        let target = revset::resolve(&repo, &idx, rev_expr)?;
        if target == *repo.workspace_working_copy(&view)? {
            return Err(CliError::Branch(
                "cannot point a branch at the working-copy change '@'; save it first or target a saved revision such as '@-'"
                    .to_owned(),
            ));
        }

        let name_bytes = name.as_bytes();
        if let Some(conflict) = find_branch_conflict(view.branches(), name_bytes) {
            return Err(CliError::Branch(format!(
                "cannot create branch '{}': conflicts with existing branch '{}'; delete '{}' or choose a different name",
                escape(name_bytes),
                escape(conflict),
                escape(conflict),
            )));
        }
        let previous = view.branch(name_bytes).cloned();
        if previous.is_some() && !force {
            return Err(CliError::Branch(format!(
                "branch '{}' already exists; pass --force to move it",
                escape(name_bytes)
            )));
        }

        let mut branches = view.branches().to_vec();
        branches.retain(|(existing, _)| existing.as_slice() != name_bytes);
        branches.push((name_bytes.to_vec(), target.clone()));
        let next_view = View::new_with_workspaces(
            view.working_copy.clone(),
            branches,
            view.tags().to_vec(),
            view.workspaces().to_vec(),
        )?;
        let target_change = load_change(repo.store(), &target)?;
        Ok((target, target_change, previous, next_view))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::BRANCH,
        &next_view,
        &[],
        None,
    )?;

    let name_bytes = name.as_bytes();
    let created = previous.is_none();
    let output = if ctx.is_json() {
        json::success(
            json_cmd,
            Json::Object(vec![
                ("name", Json::text(escape(name_bytes))),
                ("revision", Json::text(format_object_id(&target))),
                ("change_id", Json::text(target_change.id.render())),
                ("created", Json::Bool(created)),
                (
                    "previous_revision",
                    previous
                        .as_ref()
                        .map_or(Json::Null, |id| Json::text(format_object_id(id))),
                ),
                ("op_id", Json::text(format_object_id(&op))),
            ]),
        )
    } else {
        let verb = if created { "created" } else { "moved" };
        format!(
            "{verb} branch {} -> {} {}\n",
            escape(name_bytes),
            prefix(&target_change.id.render(), CHANGE_PREFIX),
            hex_prefix(target.digest(), HEX_PREFIX),
        )
    };

    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
        .and_then(|()| write_stdout(ctx, &output))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn delete(args: &BranchDeleteArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let (previous, was_active, before_head, next_view) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "branch requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;

        let name_bytes = args.name.as_bytes();
        let Some(previous) = view.branch(name_bytes).cloned() else {
            return Err(CliError::Branch(format!(
                "branch '{}' does not exist",
                escape(name_bytes)
            )));
        };

        let active = effective_active_branch(&repo, repo.store(), &idx, &view)?;
        let was_active = active.as_deref() == Some(name_bytes);
        if was_active && !args.force {
            return Err(CliError::Branch(format!(
                "cannot delete the currently active branch '{}'; switch to another branch, detach first, or pass --force",
                escape(name_bytes)
            )));
        }
        let before_head = head::read(&repo)?;

        let mut branches = view.branches().to_vec();
        branches.retain(|(existing, _)| existing.as_slice() != name_bytes);
        let next_view = View::new_with_workspaces(
            view.working_copy.clone(),
            branches,
            view.tags().to_vec(),
            view.workspaces().to_vec(),
        )?;
        Ok((previous, was_active, before_head, next_view))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::BRANCH,
        &next_view,
        &[],
        None,
    )?;

    let name_bytes = args.name.as_bytes();
    let detached_head = was_active
        || matches!(
            &before_head,
            Some(LocalHead::Attached(current)) if current.as_slice() == name_bytes
        );

    let output = if ctx.is_json() {
        json::success(
            "branch delete",
            Json::Object(vec![
                ("name", Json::text(escape(name_bytes))),
                ("previous_revision", Json::text(format_object_id(&previous))),
                ("detached_head", Json::Bool(detached_head)),
                ("op_id", Json::text(format_object_id(&op))),
            ]),
        )
    } else if detached_head {
        format!(
            "deleted branch {} (HEAD is now detached)\n",
            escape(name_bytes)
        )
    } else {
        format!("deleted branch {}\n", escape(name_bytes))
    };

    let post = (|| -> Result<(), CliError> {
        if detached_head {
            head::write_transition(&repo, &op, before_head, &LocalHead::Detached)?;
        }
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
        write_stdout(ctx, &output)
    })();
    post.map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })
}

fn load_change(store: &dyn ObjectStore, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&store.get(id)?).map_err(KernelError::from)?)
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}
