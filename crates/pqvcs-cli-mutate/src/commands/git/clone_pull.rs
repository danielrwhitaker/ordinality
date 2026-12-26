//! `ord git clone` and `ord git pull` implementations.

use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::dry_run::{render_dry_run_preview, run_dry_run};
use super::super::init::InitArgs;
use super::super::integrate::load_change;
use super::super::log::{hex_prefix, HEX_PREFIX};
use super::super::merge::MergeArgs;
use super::super::rebase::RebaseArgs;
use super::super::save::id_prefix;
use super::super::undo::refuse_git_in_progress;
use super::super::RunContext;
use super::{
    current_attached_branch, find_checked_git, json_output, open_write, resolve_push_remote,
};
use crate::bridge_context::DesiredHead;
use crate::display::escape;
use crate::git::binary::Git;
use crate::git::drift::ref_for_branch;
use crate::head::{self, LocalHead};
use crate::helpers::load_view;
use crate::keys::{ensure_key_store_outside_repo, LazySigner};
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::CliError;
use pqvcs_cli_runtime::OutputBuffer;

/// Arguments of `ord clone` / `ord git clone`.
#[derive(Debug, Args)]
pub struct CloneArgs {
    /// Remote repository URL or local path to clone.
    pub url: String,
    /// Target directory to clone into (defaults to the repository name derived from URL).
    pub directory: Option<PathBuf>,
    /// Branch to check out after cloning.
    #[arg(short = 'b', long = "branch", value_name = "BRANCH")]
    pub branch: Option<String>,
    /// Create a shallow clone with history truncated to the specified number of commits.
    #[arg(long, value_name = "DEPTH")]
    pub depth: Option<u32>,
    /// Initialize and clone submodules recursively.
    #[arg(long)]
    pub recursive: bool,
}

/// Arguments of `ord pull` / `ord git pull`.
#[derive(Debug, Args)]
pub struct PullArgs {
    /// Rebase local commits onto the upstream branch when diverged.
    #[arg(long, conflicts_with_all = ["ff_only", "merge"])]
    pub rebase: bool,
    /// Create a native merge revision when local and upstream branches have diverged.
    #[arg(long, conflicts_with_all = ["rebase", "ff_only"])]
    pub merge: bool,
    /// Refuse to rebase or merge; fail if a fast-forward is not possible.
    #[arg(long, conflicts_with_all = ["rebase", "merge"])]
    pub ff_only: bool,
    /// Allow pull during an active Git operation or with unsaved working-copy edits.
    #[arg(long)]
    pub force: bool,
    /// Show what pull would change without fetching or modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Remote name to fetch from (defaults to the current branch's configured remote or `origin`).
    pub remote: Option<String>,
    /// Remote branch name to integrate (defaults to the current branch's upstream branch).
    pub branch: Option<String>,
}

pub(super) fn validate_git_arg(value: &str, label: &'static str) -> Result<(), CliError> {
    if value.is_empty() || value.starts_with('-') {
        return Err(KernelError::InvalidParams(label).into());
    }
    Ok(())
}

fn derive_clone_dir_name(url: &str) -> Result<String, CliError> {
    let trimmed = url.trim_end_matches(['/', '\\']);
    let segment = trimmed
        .rsplit(['/', '\\', ':'])
        .next()
        .unwrap_or("")
        .strip_suffix(".git")
        .unwrap_or_else(|| trimmed.rsplit(['/', '\\', ':']).next().unwrap_or(""));
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(KernelError::InvalidParams(
            "could not derive target directory from clone URL; specify a destination directory",
        )
        .into());
    }
    Ok(segment.to_owned())
}

pub(super) fn clone_repo(
    args: &CloneArgs,
    ctx: &RunContext,
    json_cmd: &str,
) -> Result<(), CliError> {
    validate_git_arg(
        &args.url,
        "clone URL must be non-empty and not start with '-'",
    )?;
    if let Some(branch) = &args.branch {
        validate_git_arg(
            branch,
            "branch name must be non-empty and not start with '-'",
        )?;
    }
    let target_dir = match &args.directory {
        Some(dir) => ctx.resolve_external(dir),
        None => ctx.external_dir().join(derive_clone_dir_name(&args.url)?),
    };
    // Validate key-store boundary before cloning so a key store inside the
    // target directory fails cleanly without leaving a half-cloned repository.
    let key_store = ctx.key_store()?;
    ensure_key_store_outside_repo(&target_dir, &key_store)?;

    let existed_before = target_dir.exists();
    let git = Git::find(ctx.external_dir()).map_err(|reason| CliError::Git {
        command: "clone".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;

    let depth_str = args.depth.map(|d| d.to_string());
    let mut git_args: Vec<&OsStr> = vec![OsStr::new("clone")];
    if let Some(branch) = &args.branch {
        git_args.push(OsStr::new("--branch"));
        git_args.push(OsStr::new(branch.as_str()));
    }
    if let Some(depth) = &depth_str {
        git_args.push(OsStr::new("--depth"));
        git_args.push(OsStr::new(depth.as_str()));
    }
    if args.recursive {
        git_args.push(OsStr::new("--recursive"));
    }
    git_args.push(OsStr::new("--"));
    git_args.push(OsStr::new(args.url.as_str()));
    git_args.push(target_dir.as_os_str());

    // No `.ord` repository exists yet, so no `.ord` write lock is held during network I/O.
    if ctx.is_json() {
        let _ = git.run_clone(ctx.external_dir(), &git_args)?;
    } else {
        git.run_clone_interactive(ctx.external_dir(), &git_args)?;
    }

    let init_ctx = if ctx.is_json() {
        ctx.clone()
            .with_output_buffers(OutputBuffer::new(), OutputBuffer::new())
    } else {
        ctx.clone()
    };
    let init_res = super::super::init::init(
        &InitArgs {
            git: true,
            no_git: false,
            strict: false,
            sha512: false,
            directory: Some(target_dir.clone()),
        },
        &init_ctx,
    );
    if let Err(err) = init_res {
        if !existed_before && target_dir.exists() {
            if fs::remove_dir_all(&target_dir).is_ok() {
                return Err(err);
            }
            return Err(CliError::Integrate(format!(
                "colocated initialization failed after cloning into '{}': {err}; \
                 cleanup failed — remove the directory or run 'ord init {}' to recover",
                escape(target_dir.as_os_str().as_encoded_bytes()),
                escape(target_dir.as_os_str().as_encoded_bytes()),
            )));
        }
        return Err(CliError::Integrate(format!(
            "colocated initialization failed after cloning into '{}': {err}; \
             Git clone was left intact — resolve the error and run 'ord init {}' to finish setup",
            escape(target_dir.as_os_str().as_encoded_bytes()),
            escape(target_dir.as_os_str().as_encoded_bytes()),
        )));
    }
    if ctx.is_json() {
        let out = json_output::format_clone_json(
            json_cmd,
            &args.url,
            &target_dir,
            args.branch.as_deref(),
            args.depth,
            args.recursive,
        );
        return super::super::save::write_stdout(ctx, &out);
    }
    Ok(())
}

fn resolve_upstream_branch(git: &Git, current_branch: &str, explicit: Option<&str>) -> String {
    if let Some(branch) = explicit {
        return branch.to_owned();
    }
    let key = format!("branch.{current_branch}.merge");
    if let Ok(out) = git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--get"),
            OsStr::new(key.as_str()),
        ],
        b"",
    ) && let Ok(text) = std::str::from_utf8(&out)
    {
        let trimmed = text.trim();
        if let Some(branch) = trimmed.strip_prefix("refs/heads/") {
            if !branch.is_empty() {
                return branch.to_owned();
            }
        } else if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    current_branch.to_owned()
}

pub(super) fn pull(args: &PullArgs, ctx: &RunContext, json_cmd: &str) -> Result<(), CliError> {
    if let Some(remote) = &args.remote {
        validate_git_arg(
            remote,
            "remote name must be non-empty and not start with '-'",
        )?;
    }
    if let Some(branch) = &args.branch {
        validate_git_arg(
            branch,
            "branch name must be non-empty and not start with '-'",
        )?;
    }
    if args.dry_run {
        return pull_dry_run(args, ctx, json_cmd);
    }

    let (repo, mut idx, key_store) = open_write(ctx)?;
    refuse_git_in_progress(&repo, args.force)?;
    let verified_key_store = ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let signer = LazySigner::from_verified(&repo, verified_key_store.clone(), SystemClock.now())?
        .with_notice(ctx.stderr_writer());
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    super::super::prepare_before_snapshot(&repo, &mut idx, &signer, &signer)?;
    let git = find_checked_git(&repo, "pull")?;
    let current_branch = current_attached_branch(&git).ok_or_else(|| CliError::Git {
        command: "pull".to_owned(),
        status: None,
        stderr: "HEAD is detached; switch to a branch before pulling".to_owned(),
    })?;
    let remote = resolve_push_remote(&git, args.remote.as_deref(), Some(&current_branch))?;
    let upstream_branch = resolve_upstream_branch(&git, &current_branch, args.branch.as_deref());

    let mut fetch_args: Vec<&OsStr> = vec![OsStr::new("fetch"), OsStr::new(remote.as_str())];
    if let Some(branch) = &args.branch {
        fetch_args.push(OsStr::new(branch.as_str()));
    }
    // Release the repository write lock during remote network I/O so concurrent
    // `ord` commands do not block until `LOCK_WAIT`.
    drop(signer);
    drop(idx);
    drop(repo);
    if ctx.is_json() {
        let _ = git.run(&fetch_args, b"")?;
    } else {
        git.run_interactive(&fetch_args)?;
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let signer = LazySigner::from_verified(&repo, verified_key_store, SystemClock.now())?
        .with_notice(ctx.stderr_writer());
    let mut bridge = super::super::BridgeContext::default();
    let _imported = crate::git::sync::import_before_snapshot_with_context(
        &repo,
        &mut idx,
        &signer,
        &mut bridge,
    )?;
    let report =
        crate::wc::scan::snapshot_with_context(&repo, &mut idx, &signer, &[], &mut bridge)?;
    super::super::save::print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "pull requires the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let current_wc = load_change(repo.store(), &view.working_copy)?;
    let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
    let parent_tree = match current_wc.parents.first() {
        Some(parent) => load_change(repo.store(), parent)?.tree,
        None => empty_tree,
    };
    if current_wc.tree != parent_tree && !args.force {
        return Err(CliError::Integrate(
            "working copy has unsaved changes; run 'ord save', 'ord stash push', or pass --force"
                .to_owned(),
        ));
    }

    let upstream_ref = format!("{remote}/{upstream_branch}");
    let mapping = crate::git::mapping::load(&repo, &idx)?;
    let upstream_rev = mapping
        .remote_branches()
        .get(upstream_ref.as_bytes())
        .cloned()
        .or_else(|| revset::resolve(&repo, &idx, &upstream_ref).ok())
        .ok_or_else(|| CliError::UnknownRevision(upstream_ref.clone()))?;

    let local_rev = view.branch(current_branch.as_bytes()).cloned();
    if local_rev.as_ref() == Some(&upstream_rev) {
        if ctx.is_json() {
            let rev_str = upstream_rev.render();
            let out = json_output::format_pull_json(
                json_cmd,
                "up_to_date",
                false,
                &remote,
                &current_branch,
                &upstream_ref,
                Some(&rev_str),
            );
            return super::super::save::write_stdout(ctx, &out);
        }
        return super::super::save::write_stdout(ctx, "Already up to date.\n");
    }

    let upstream_ancestors = revset::ancestors_of(&repo, [upstream_rev.clone()])?;
    let can_ff = match &local_rev {
        None => true,
        Some(local) => upstream_ancestors.contains(local),
    };
    if let Some(local) = &local_rev {
        let local_ancestors = revset::ancestors_of(&repo, [local.clone()])?;
        if local_ancestors.contains(&upstream_rev) {
            if ctx.is_json() {
                let rev_str = local.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "up_to_date",
                    false,
                    &remote,
                    &current_branch,
                    &upstream_ref,
                    Some(&rev_str),
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            return super::super::save::write_stdout(ctx, "Already up to date.\n");
        }
    }

    if can_ff {
        let upstream_change = load_change(repo.store(), &upstream_rev)?;
        let now = SystemClock.now();
        let new_wc_change = Change {
            id: ChangeId::random()?,
            parents: vec![upstream_rev.clone()],
            predecessors: vec![view.working_copy.clone()],
            tree: upstream_change.tree.clone(),
            description: Vec::new(),
            time: now,
        };
        let mut branches = view.branches().to_vec();
        branches.retain(|(name, _)| name.as_slice() != current_branch.as_bytes());
        branches.push((current_branch.as_bytes().to_vec(), upstream_rev.clone()));
        let before_head = head::read(&repo)?;
        let (new_wc_rev, next_view) = repo.with_store_batch(|batch| {
            let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
            let next_view = View::new_with_workspaces(
                view.working_copy.clone(),
                branches,
                view.tags().to_vec(),
                view.workspaces().to_vec(),
            )?
            .with_workspace_revision(repo.workspace_name().as_bytes(), new_wc_rev.clone())?;
            Ok((new_wc_rev, next_view))
        })?;

        let needs_checkout = current_wc.tree != upstream_change.tree;
        if needs_checkout {
            checkout::begin(&repo, &current_wc.tree, &upstream_change.tree)?;
        }
        let op = record(
            &repo,
            &mut idx,
            signer.resolve()?,
            op_type::SWITCH,
            &next_view,
            std::slice::from_ref(&new_wc_rev),
            None,
        )?;
        head::write_transition(
            &repo,
            &op,
            before_head,
            &LocalHead::Attached(current_branch.as_bytes().to_vec()),
        )?;
        bridge.set_desired_head(DesiredHead::Attached(ref_for_branch(
            current_branch.as_bytes(),
        )));

        if needs_checkout {
            checkout::checkout(
                &repo,
                &mut idx,
                &signer,
                &current_wc.tree,
                &upstream_change.tree,
            )
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
        }
        let out = if ctx.is_json() {
            let rev_str = upstream_rev.render();
            json_output::format_pull_json(
                json_cmd,
                "fast_forward",
                false,
                &remote,
                &current_branch,
                &upstream_ref,
                Some(&rev_str),
            )
        } else {
            format!(
                "Fast-forwarded {} to {} ({})\n",
                escape(current_branch.as_bytes()),
                hex_prefix(upstream_rev.digest(), HEX_PREFIX),
                escape(upstream_ref.as_bytes()),
            )
        };
        return super::super::save::write_stdout(ctx, &out)
            .and_then(|()| {
                super::super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            })
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    if args.ff_only {
        return Err(CliError::Integrate(format!(
            "cannot fast-forward '{}': diverged from '{}'; run 'ord pull --rebase' or 'ord pull --merge'",
            escape(current_branch.as_bytes()),
            escape(upstream_ref.as_bytes()),
        )));
    }

    // Diverged: release our write lock and delegate to native `ord merge` or `ord rebase`.
    drop(bridge);
    drop(signer);
    drop(idx);
    drop(repo);
    let sub_ctx = if ctx.is_json() {
        ctx.clone()
            .with_output_buffers(OutputBuffer::new(), OutputBuffer::new())
    } else {
        ctx.clone()
    };
    let action = if args.merge {
        let merge_msg = format!("Merge {} into {}", upstream_ref, current_branch);
        super::super::merge::merge(
            &MergeArgs {
                revisions: vec![upstream_ref.clone()],
                message: Some(merge_msg),
                no_ff: false,
                force: args.force,
                dry_run: false,
            },
            &sub_ctx,
        )?;
        "merge"
    } else {
        super::super::rebase::rebase(
            &RebaseArgs {
                revision: None,
                source: None,
                branch: Some(current_branch.clone()),
                destination: vec![upstream_ref.clone()],
                force: args.force,
                dry_run: false,
            },
            &sub_ctx,
        )?;
        "rebase"
    };
    if ctx.is_json() {
        let rev_str = upstream_rev.render();
        let out = json_output::format_pull_json(
            json_cmd,
            action,
            false,
            &remote,
            &current_branch,
            &upstream_ref,
            Some(&rev_str),
        );
        return super::super::save::write_stdout(ctx, &out);
    }
    Ok(())
}

fn pull_dry_run(args: &PullArgs, ctx: &RunContext, json_cmd: &str) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, json_cmd, |state| {
        if !crate::git::colocate::is_colocated(state.repo) {
            return Err(CliError::NotColocated);
        }
        let git = find_checked_git(state.repo, "pull")?;
        let current_branch = current_attached_branch(&git).ok_or_else(|| CliError::Git {
            command: "pull".to_owned(),
            status: None,
            stderr: "HEAD is detached; switch to a branch before pulling".to_owned(),
        })?;
        let remote = resolve_push_remote(&git, args.remote.as_deref(), Some(&current_branch))?;
        let upstream_branch =
            resolve_upstream_branch(&git, &current_branch, args.branch.as_deref());
        let upstream_ref = format!("{remote}/{upstream_branch}");

        let view = state.effective_view()?;
        let mapping = crate::git::mapping::load_read_only(state.repo, state.idx)?;
        let Some(upstream_rev) = mapping
            .remote_branches()
            .get(upstream_ref.as_bytes())
            .cloned()
        else {
            if ctx.is_json() {
                let out = json_output::format_pull_json(
                    json_cmd,
                    "fetch",
                    true,
                    &remote,
                    &current_branch,
                    &upstream_ref,
                    None,
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            return super::super::save::write_stdout(
                ctx,
                &format!(
                    "Would fetch from {} and integrate {} into {}.\n",
                    escape(remote.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                    escape(current_branch.as_bytes()),
                ),
            );
        };
        let local_rev = view.branch(current_branch.as_bytes()).cloned();
        if local_rev.as_ref() == Some(&upstream_rev) {
            if ctx.is_json() {
                let rev_str = upstream_rev.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "up_to_date",
                    true,
                    &remote,
                    &current_branch,
                    &upstream_ref,
                    Some(&rev_str),
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            return super::super::save::write_stdout(
                ctx,
                &format!(
                    "Would fetch from {}; {} is currently up to date with {}.\n",
                    escape(remote.as_bytes()),
                    escape(current_branch.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                ),
            );
        }
        let upstream_ancestors = revset::ancestors_of_with(state.overlay, [upstream_rev.clone()])?;
        let can_ff = match &local_rev {
            None => true,
            Some(local) => upstream_ancestors.contains(local),
        };
        if can_ff {
            if ctx.is_json() {
                let rev_str = upstream_rev.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "fast_forward",
                    true,
                    &remote,
                    &current_branch,
                    &upstream_ref,
                    Some(&rev_str),
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            let current_wc = load_change(state.overlay, &view.working_copy)?;
            let upstream_change = load_change(state.overlay, &upstream_rev)?;
            let header = format!(
                "would fast-forward {} to {} ({})",
                escape(current_branch.as_bytes()),
                hex_prefix(upstream_rev.digest(), HEX_PREFIX),
                escape(upstream_ref.as_bytes()),
            );
            let out = render_dry_run_preview(
                state.overlay,
                &header,
                &current_wc.tree,
                &upstream_change.tree,
                ctx.presentation().style(),
            )?;
            super::super::save::write_stdout(ctx, &out)
        } else if args.ff_only {
            Err(CliError::Integrate(format!(
                "cannot fast-forward '{}': diverged from '{}'; run 'ord pull --rebase' or 'ord pull --merge'",
                escape(current_branch.as_bytes()),
                escape(upstream_ref.as_bytes()),
            )))
        } else if args.merge {
            if ctx.is_json() {
                let rev_str = upstream_rev.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "merge",
                    true,
                    &remote,
                    &current_branch,
                    &upstream_ref,
                    Some(&rev_str),
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            super::super::save::write_stdout(
                ctx,
                &format!(
                    "Would fetch from {} and merge {} into {}.\n",
                    escape(remote.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                    escape(current_branch.as_bytes()),
                ),
            )
        } else {
            if ctx.is_json() {
                let rev_str = upstream_rev.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "rebase",
                    true,
                    &remote,
                    &current_branch,
                    &upstream_ref,
                    Some(&rev_str),
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            super::super::save::write_stdout(
                ctx,
                &format!(
                    "Would fetch from {} and rebase {} onto {}.\n",
                    escape(remote.as_bytes()),
                    escape(current_branch.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                ),
            )
        }
    })
}
