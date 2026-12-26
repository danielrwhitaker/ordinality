//! `ord workspace {add, list, forget, update-stale}`: native multi-workspace
//! management and linked Git worktree colocation.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Args, Subcommand};
use pqvcs_cli_core::helpers::strip_windows_verbatim_prefix;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::colocate;
use crate::git::mapping;
use crate::json::{self, Json};
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::scan::SnapshotReport;

/// Subcommands of `ord workspace`.
#[derive(Debug, Subcommand)]
pub enum WorkspaceCommand {
    /// Add a new secondary workspace (and linked Git worktree when colocated).
    Add(WorkspaceAddArgs),
    /// List workspaces tracked in the repository View.
    List(WorkspaceListArgs),
    /// Stop tracking a secondary workspace in the repository View.
    Forget(WorkspaceForgetArgs),
    /// Update a stale workspace working copy to match its current revision in the View.
    UpdateStale(WorkspaceUpdateStaleArgs),
}

/// Arguments of `ord workspace add`.
#[derive(Debug, Args)]
pub struct WorkspaceAddArgs {
    /// Directory path for the new workspace (or an existing linked Git worktree).
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
    /// Name for the workspace (defaults to the directory basename).
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Revision to base the new workspace on (defaults to `@-`, or the initial root).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
}

/// Arguments of `ord workspace list`.
#[derive(Debug, Args)]
pub struct WorkspaceListArgs {}

/// Arguments of `ord workspace forget`.
#[derive(Debug, Args)]
pub struct WorkspaceForgetArgs {
    /// Name of the secondary workspace to forget.
    #[arg(value_name = "NAME")]
    pub name: String,
}

/// Arguments of `ord workspace update-stale`.
#[derive(Debug, Args)]
pub struct WorkspaceUpdateStaleArgs {}

/// Dispatches an `ord workspace` subcommand.
pub fn workspace(command: &WorkspaceCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        WorkspaceCommand::Add(args) => add(args, ctx),
        WorkspaceCommand::List(args) => list(args, ctx),
        WorkspaceCommand::Forget(args) => forget(args, ctx),
        WorkspaceCommand::UpdateStale(args) => update_stale(args, ctx),
    }
}

fn add(args: &WorkspaceAddArgs, ctx: &RunContext) -> Result<(), CliError> {
    let ws_root = if args.path.is_absolute() {
        args.path.clone()
    } else {
        ctx.external_dir().join(&args.path)
    };
    let name = match &args.name {
        Some(n) => n.clone(),
        None => ws_root
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                CliError::Workspace(
                    "could not infer a UTF-8 workspace name from the target path; pass --name"
                        .to_owned(),
                )
            })?
            .to_owned(),
    };
    Repo::validate_workspace_name(&name)?;

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace add requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    if view.workspace(name.as_bytes()).is_some() {
        return Err(CliError::Workspace(format!(
            "workspace '{name}' already exists"
        )));
    }
    if ws_root.join(".ord").exists() {
        return Err(CliError::Workspace(format!(
            "target path '{}' already contains a .ord directory",
            ws_root.display()
        )));
    }

    let (new_parents, new_tree) = match args.revision.as_deref() {
        Some(rev_expr) => {
            let base_rev = revset::resolve(&repo, &idx, rev_expr)?;
            let base_change = load_change(&repo, &base_rev)?;
            (vec![base_rev], base_change.tree)
        }
        None => {
            let active_wc = repo.workspace_working_copy(&view)?;
            let active_change = load_change(&repo, active_wc)?;
            match active_change.parents.first() {
                Some(parent_rev) => {
                    let parent_change = load_change(&repo, parent_rev)?;
                    (vec![parent_rev.clone()], parent_change.tree)
                }
                None => (Vec::new(), active_change.tree),
            }
        }
    };

    let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
    let now = SystemClock.now();
    let new_change = Change {
        id: ChangeId::random()?,
        parents: new_parents.clone(),
        predecessors: Vec::new(),
        tree: new_tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let new_rev = repo.store().put(&new_change.encode()?)?;
    let next_view = view.with_workspace_revision(name.as_bytes(), new_rev.clone())?;

    let colocated = super::has_colocated_git(&repo);
    let mut created_dir = false;
    let mut created_git_worktree = false;
    let mut initialized_ord = false;

    let setup_result: Result<bool, CliError> = (|| {
        let mut attached_or_created_git_wt = false;
        if colocated {
            let primary_git = colocate::resolve_git_dirs(repo.root())?;
            if ws_root.join(".git").exists() {
                let ws_git = colocate::resolve_git_dirs(&ws_root)?;
                let primary_common =
                    fs::canonicalize(&primary_git.common_dir).unwrap_or(primary_git.common_dir);
                let ws_common = fs::canonicalize(&ws_git.common_dir).unwrap_or(ws_git.common_dir);
                if !ws_git.is_linked_worktree || ws_common != primary_common {
                    return Err(CliError::Workspace(format!(
                        "target '{}' has a .git entry that is not a linked Git worktree of this repository",
                        ws_root.display()
                    )));
                }
                colocate::add_exclude_for_root(&ws_root)?;
                attached_or_created_git_wt = true;
            } else {
                let commit_hex = resolve_git_commit_for_worktree(&repo, &idx, new_parents.first())?;
                run_git_worktree_add(repo.root(), &ws_root, &commit_hex)?;
                created_git_worktree = true;
                colocate::add_exclude_for_root(&ws_root)?;
                attached_or_created_git_wt = true;
            }
        } else if !ws_root.exists() {
            fs::create_dir_all(&ws_root).map_err(|source| CliError::Io {
                path: ws_root.clone(),
                source,
            })?;
            created_dir = true;
        } else if !ws_root.is_dir() {
            return Err(CliError::Workspace(format!(
                "target path '{}' exists and is not a directory",
                ws_root.display()
            )));
        }

        Repo::init_secondary_workspace(&ws_root, &name, repo.dir(), &new_rev)?;
        initialized_ord = true;

        if !attached_or_created_git_wt && new_tree != empty_tree {
            let ws_repo = Repo::open(&ws_root, LockMode::Write)?;
            checkout::begin(&ws_repo, &empty_tree, &new_tree)?;
            checkout::checkout(&ws_repo, &mut idx, &signer, &empty_tree, &new_tree)?;
            ws_repo.write_wc_rev(&new_rev)?;
        }
        Ok(attached_or_created_git_wt)
    })();

    let git_worktree = match setup_result {
        Ok(wt) => wt,
        Err(err) => {
            if initialized_ord {
                let _ = fs::remove_dir_all(ws_root.join(".ord"));
            }
            if created_git_worktree {
                let _ = run_git_worktree_remove(repo.root(), &ws_root);
            } else if created_dir {
                let _ = fs::remove_dir_all(&ws_root);
            }
            return Err(err);
        }
    };

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::WORKSPACE,
        &next_view,
        std::slice::from_ref(&new_rev),
        None,
    )?;

    let short_change = prefix(&new_change.id.render(), CHANGE_PREFIX).to_owned();
    let short_rev = hex_prefix(new_rev.digest(), HEX_PREFIX);
    let output = if ctx.is_json() {
        json::success(
            "workspace add",
            Json::Object(vec![
                ("name", Json::text(name)),
                ("path", Json::text(ws_root.display().to_string())),
                ("change_id", Json::text(new_change.id.render())),
                ("revision", Json::text(format_object_id(&new_rev))),
                ("git_worktree", Json::Bool(git_worktree)),
                ("operation", Json::text(format_object_id(&op))),
            ]),
        )
    } else {
        format!(
            "added workspace {name} at {} ({short_change} {short_rev})\n",
            ws_root.display()
        )
    };
    ctx.write_stdout(&output)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn list(_args: &WorkspaceListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let Some(view_id) = idx.current_view() else {
        if ctx.is_json() {
            return ctx.write_stdout(&json::success(
                "workspace list",
                Json::Object(vec![("workspaces", Json::Array(Vec::new()))]),
            ));
        }
        return Ok(());
    };
    let view = load_view(&repo, view_id)?;
    let active_name = repo.workspace_name();

    let mut entries: Vec<(String, ObjectId, bool)> =
        Vec::with_capacity(1usize.saturating_add(view.workspaces().len()));
    entries.push((
        Repo::DEFAULT_WORKSPACE_NAME.to_owned(),
        view.working_copy.clone(),
        active_name == Repo::DEFAULT_WORKSPACE_NAME,
    ));
    for (name_bytes, rev) in view.workspaces() {
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let current = active_name.as_bytes() == name_bytes.as_slice();
        entries.push((name, rev.clone(), current));
    }

    if ctx.is_json() {
        let mut items = Vec::with_capacity(entries.len());
        for (name, rev, current) in &entries {
            let change = load_change(&repo, rev)?;
            items.push(Json::Object(vec![
                ("name", Json::text(name.clone())),
                ("current", Json::Bool(*current)),
                ("change_id", Json::text(change.id.render())),
                ("revision", Json::text(format_object_id(rev))),
                ("description", Json::text(escape(&change.description))),
            ]));
        }
        return ctx.write_stdout(&json::success(
            "workspace list",
            Json::Object(vec![("workspaces", Json::Array(items))]),
        ));
    }

    let mut out = String::new();
    for (name, rev, current) in &entries {
        let change = load_change(&repo, rev)?;
        let marker = if *current { "*" } else { " " };
        let change_id = change.id.render();
        let change_short = prefix(&change_id, CHANGE_PREFIX);
        let rev_short = hex_prefix(rev.digest(), HEX_PREFIX);
        let desc = if change.description.is_empty() {
            "(no description)".to_owned()
        } else {
            escape(&change.description)
        };
        let _ = writeln!(out, "{marker} {name}: {change_short} {rev_short} {desc}");
    }
    ctx.write_stdout(&out)
}

fn forget(args: &WorkspaceForgetArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.name == Repo::DEFAULT_WORKSPACE_NAME {
        return Err(CliError::Workspace(
            "cannot forget the default workspace".to_owned(),
        ));
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace forget requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    if view.workspace(args.name.as_bytes()).is_none() {
        return Err(CliError::Workspace(format!(
            "workspace '{}' does not exist",
            args.name
        )));
    }
    let next_view = view.without_workspace(args.name.as_bytes())?;
    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::WORKSPACE,
        &next_view,
        &[],
        None,
    )?;

    let output = if ctx.is_json() {
        json::success(
            "workspace forget",
            Json::Object(vec![
                ("name", Json::text(args.name.clone())),
                ("operation", Json::text(format_object_id(&op))),
            ]),
        )
    } else {
        format!("forgot workspace {}\n", args.name)
    };
    ctx.write_stdout(&output)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn update_stale(_args: &WorkspaceUpdateStaleArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let mut notice = ctx.stderr_writer();
    let signer =
        crate::keys::current_signer_with_notice(&repo, &key_store, SystemClock.now(), &mut notice)?;

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace update-stale requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    let target_rev = repo.workspace_working_copy(&view)?.clone();
    let recorded_rev = repo.read_wc_rev()?;
    let updated = recorded_rev.as_ref() != Some(&target_rev);

    if updated {
        let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
        let from_tree = match &recorded_rev {
            Some(old_rev) => load_change(&repo, old_rev)
                .map(|c| c.tree)
                .unwrap_or_else(|_| empty_tree.clone()),
            None => empty_tree,
        };
        let to_tree = load_change(&repo, &target_rev)?.tree;
        checkout::begin(&repo, &from_tree, &to_tree)?;
        checkout::checkout(&repo, &mut idx, &signer, &from_tree, &to_tree)?;
        repo.write_wc_rev(&target_rev)?;
    }

    let target_change = load_change(&repo, &target_rev)?;
    let output = if ctx.is_json() {
        json::success(
            "workspace update-stale",
            Json::Object(vec![
                ("workspace", Json::text(repo.workspace_name().to_owned())),
                ("updated", Json::Bool(updated)),
                ("change_id", Json::text(target_change.id.render())),
                ("revision", Json::text(format_object_id(&target_rev))),
            ]),
        )
    } else if updated {
        format!(
            "updated workspace {} to {} {}\n",
            repo.workspace_name(),
            prefix(&target_change.id.render(), CHANGE_PREFIX),
            hex_prefix(target_rev.digest(), HEX_PREFIX),
        )
    } else {
        format!(
            "workspace {} is already up to date\n",
            repo.workspace_name()
        )
    };
    ctx.write_stdout(&output)
}

fn resolve_git_commit_for_worktree(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    base_rev: Option<&ObjectId>,
) -> Result<String, CliError> {
    if let Some(rev) = base_rev {
        let mapping = mapping::load(repo, idx)?;
        if let Some(git_id) = mapping.git_for_revision(rev) {
            return Ok(hex::encode(git_id.bytes()));
        }
    }
    let root = strip_windows_verbatim_prefix(repo.root());
    let output = Command::new("git")
        .arg("-C")
        .arg(root.as_ref())
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map_err(|source| CliError::Io {
            path: PathBuf::from("git"),
            source,
        })?;
    if !output.status.success() {
        return Err(CliError::Workspace(
            "cannot create a linked Git worktree before the first Git commit; run `ord save` first"
                .to_owned(),
        ));
    }
    let hex = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if hex.is_empty() {
        return Err(CliError::Workspace(
            "git rev-parse HEAD returned an empty commit ID".to_owned(),
        ));
    }
    Ok(hex)
}

fn run_git_worktree_add(
    primary_root: &Path,
    ws_root: &Path,
    commit_hex: &str,
) -> Result<(), CliError> {
    let primary_root = strip_windows_verbatim_prefix(primary_root);
    let ws_root = strip_windows_verbatim_prefix(ws_root);
    let output = Command::new("git")
        .arg("-C")
        .arg(primary_root.as_ref())
        .args(["worktree", "add", "--detach"])
        .arg(ws_root.as_ref())
        .arg(commit_hex)
        .output()
        .map_err(|source| CliError::Io {
            path: PathBuf::from("git"),
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(CliError::Workspace(format!(
            "git worktree add failed: {stderr}"
        )));
    }
    Ok(())
}

fn run_git_worktree_remove(primary_root: &Path, ws_root: &Path) -> Result<(), CliError> {
    let primary_root = strip_windows_verbatim_prefix(primary_root);
    let ws_root = strip_windows_verbatim_prefix(ws_root);
    let _ = Command::new("git")
        .arg("-C")
        .arg(primary_root.as_ref())
        .args(["worktree", "remove", "--force"])
        .arg(ws_root.as_ref())
        .output();
    Ok(())
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}

fn print_snapshot_warnings(ctx: &RunContext, report: &SnapshotReport) {
    for warning in &report.warnings {
        ctx.write_stderr_line(&format!("ord: warning: {warning}"));
    }
}
