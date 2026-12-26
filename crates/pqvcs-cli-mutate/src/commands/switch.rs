//! `ord switch <target> [-c|--create] [--detach] [-r|--revision <REV>] [-n|--dry-run] [-f|--force] [--json]`:
//! switch the active branch or detach HEAD, snapshotting working-copy changes,
//! checking out the target tree crash-safely, updating `.ord/head`, and
//! syncing colocated Git `HEAD`.

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::branch::{find_branch_conflict, validate_branch_name};
use super::dry_run::{render_dry_run_preview, run_dry_run};
use super::integrate::{after_snapshot, load_change};
use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::head::{self, LocalHead};
use crate::helpers::load_view;
use crate::json::{self, Json};
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;

/// Arguments of `ord switch`.
#[derive(Debug, Args)]
pub struct SwitchArgs {
    /// Branch name to switch to (or create with `-c`), or revision to detach at with `--detach`.
    #[arg(value_name = "TARGET", required_unless_present = "detach")]
    pub target: Option<String>,
    /// Create a new branch named `<TARGET>` and switch to it.
    #[arg(short = 'c', long, conflicts_with = "detach")]
    pub create: bool,
    /// Detach HEAD at the target revision (defaults to `@-` when `<TARGET>` is omitted).
    #[arg(long, conflicts_with = "create")]
    pub detach: bool,
    /// Starting revision when creating a branch with `-c`/`--create` (defaults to `@-`).
    #[arg(
        short = 'r',
        long = "revision",
        value_name = "REV",
        requires = "create"
    )]
    pub revision: Option<String>,
    /// Preview planned branch and working-copy changes without mutating `.ord/`, `.git/`, or the working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Allow switching during an active Git merge or rebase.
    #[arg(short = 'f', long)]
    pub force: bool,
}

struct SwitchPlan {
    current: Change,
    target_rev: ObjectId,
    target_change: Change,
    next_branches: Vec<(Vec<u8>, ObjectId)>,
    next_head: LocalHead,
    created_branch: bool,
}

/// Switches to an existing branch, creates and switches to a new branch, or
/// detaches HEAD at a revision.
pub fn switch(args: &SwitchArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return switch_dry_run(args, ctx);
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let (plan, before_head, next_wc_id, next_view) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "switch requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let plan = plan_switch(&repo, repo.store(), &idx, &view, args)?;
        let before_head = head::read(&repo)?;

        let next_wc = Change {
            id: ChangeId::random()?,
            parents: vec![plan.target_rev.clone()],
            predecessors: Vec::new(),
            tree: plan.target_change.tree.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let next_wc_id = repo.store().put(&next_wc.encode()?)?;
        let next_view = View::new_with_workspaces(
            view.working_copy.clone(),
            plan.next_branches.clone(),
            view.tags().to_vec(),
            view.workspaces().to_vec(),
        )?;
        let next_view = repo.with_workspace_revision(&next_view, next_wc_id.clone())?;
        checkout::begin(&repo, &plan.current.tree, &plan.target_change.tree)?;
        Ok((plan, before_head, next_wc_id, next_view))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::SWITCH,
        &next_view,
        std::slice::from_ref(&next_wc_id),
        None,
    )?;

    let post = (|| -> Result<(), CliError> {
        let checkout_report = checkout::checkout(
            &repo,
            &mut idx,
            &signer,
            &plan.current.tree,
            &plan.target_change.tree,
        )?;
        head::write_transition(&repo, &op, before_head, &plan.next_head)?;
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
        let output = render_switch_output(&plan, &op, &checkout_report, ctx.is_json());
        write_stdout(ctx, &output)
    })();

    post.map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })
}

fn switch_dry_run(args: &SwitchArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord switch", |state| {
        let view = state.effective_view()?;
        let plan = plan_switch(state.repo, state.overlay, state.idx, &view, args)?;
        if ctx.is_json() {
            let mut cache = TreeCache::new(state.overlay);
            let diff = cache.diff_trees(&plan.current.tree, &plan.target_change.tree)?;
            let mut changes = Vec::with_capacity(diff.len());
            for (path, entry) in &diff {
                let action = match (&entry.old, &entry.new) {
                    (Some(_), Some(_)) => "revert",
                    (Some(_), None) => "remove",
                    (None, Some(_)) => "restore",
                    (None, None) => continue,
                };
                changes.push(Json::Object(vec![
                    ("path", Json::text(escape(path))),
                    ("action", Json::text(action)),
                ]));
            }
            let body = json::success(
                "switch",
                Json::Object(vec![
                    ("dry_run", Json::Bool(true)),
                    ("head", head_json(&plan.next_head)),
                    ("created_branch", Json::Bool(plan.created_branch)),
                    ("revision", Json::text(format_object_id(&plan.target_rev))),
                    ("change_id", Json::text(plan.target_change.id.render())),
                    ("paths", Json::Array(changes)),
                ]),
            );
            return write_stdout(ctx, &body);
        }

        let header = format_dry_run_header(&plan);
        let out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current.tree,
            &plan.target_change.tree,
            ctx.presentation().style(),
        )?;
        write_stdout(ctx, &out)
    })
}

fn plan_switch(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &SwitchArgs,
) -> Result<SwitchPlan, CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    let current = load_change(store, active_wc)?;

    if args.detach {
        let rev_expr = args.target.as_deref().unwrap_or("@-");
        let target_rev = revset::resolve_with(repo, store, idx, Some(view), rev_expr)?;
        if target_rev == *active_wc {
            return Err(CliError::Switch(
                "cannot switch to the working-copy change '@'; save it first or target a saved revision such as '@-'"
                    .to_owned(),
            ));
        }
        let target_change = load_change(store, &target_rev)?;
        return Ok(SwitchPlan {
            current,
            target_rev,
            target_change,
            next_branches: view.branches().to_vec(),
            next_head: LocalHead::Detached,
            created_branch: false,
        });
    }

    let target_name = args
        .target
        .as_deref()
        .ok_or_else(|| CliError::Switch("switch requires a target branch name".to_owned()))?;
    let name_bytes = target_name.as_bytes();

    if args.create {
        validate_branch_name(target_name)?;
        if let Some(conflict) = find_branch_conflict(view.branches(), name_bytes) {
            return Err(CliError::Branch(format!(
                "cannot create branch '{}': conflicts with existing branch '{}'; delete '{}' or choose a different name",
                escape(name_bytes),
                escape(conflict),
                escape(conflict),
            )));
        }
        if view.branch(name_bytes).is_some() {
            return Err(CliError::Switch(format!(
                "branch '{}' already exists; run 'ord switch {}' to switch to it",
                escape(name_bytes),
                escape(name_bytes),
            )));
        }
        let start_expr = args.revision.as_deref().unwrap_or("@-");
        let target_rev = revset::resolve_with(repo, store, idx, Some(view), start_expr)?;
        if target_rev == *active_wc {
            return Err(CliError::Switch(
                "cannot create a branch at the working-copy change '@'; save it first or pass '-r @-'"
                    .to_owned(),
            ));
        }
        let target_change = load_change(store, &target_rev)?;
        let mut next_branches = view.branches().to_vec();
        next_branches.push((name_bytes.to_vec(), target_rev.clone()));
        return Ok(SwitchPlan {
            current,
            target_rev,
            target_change,
            next_branches,
            next_head: LocalHead::Attached(name_bytes.to_vec()),
            created_branch: true,
        });
    }

    let Some(target_rev) = view.branch(name_bytes).cloned() else {
        return Err(CliError::Switch(format!(
            "branch '{}' does not exist; pass --create (-c) to create it or --detach to switch to a revision",
            escape(name_bytes),
        )));
    };
    let target_change = load_change(store, &target_rev)?;
    Ok(SwitchPlan {
        current,
        target_rev,
        target_change,
        next_branches: view.branches().to_vec(),
        next_head: LocalHead::Attached(name_bytes.to_vec()),
        created_branch: false,
    })
}

fn head_json(head: &LocalHead) -> Json {
    match head {
        LocalHead::Attached(name) => Json::Object(vec![
            ("state", Json::text("attached")),
            ("branch", Json::text(escape(name))),
        ]),
        LocalHead::Detached => Json::Object(vec![
            ("state", Json::text("detached")),
            ("branch", Json::Null),
        ]),
    }
}

fn format_dry_run_header(plan: &SwitchPlan) -> String {
    let change_id = plan.target_change.id.render();
    let change = prefix(&change_id, CHANGE_PREFIX);
    let rev = hex_prefix(plan.target_rev.digest(), HEX_PREFIX);
    match &plan.next_head {
        LocalHead::Attached(name) if plan.created_branch => {
            format!(
                "would create and switch to branch {} at {change} {rev}",
                escape(name)
            )
        }
        LocalHead::Attached(name) => {
            format!("would switch to branch {} at {change} {rev}", escape(name))
        }
        LocalHead::Detached => format!("would detach HEAD at {change} {rev}"),
    }
}

fn render_switch_output(
    plan: &SwitchPlan,
    op: &ObjectId,
    checkout_report: &checkout::CheckoutReport,
    as_json: bool,
) -> String {
    if as_json {
        return json::success(
            "switch",
            Json::Object(vec![
                ("dry_run", Json::Bool(false)),
                ("head", head_json(&plan.next_head)),
                ("created_branch", Json::Bool(plan.created_branch)),
                ("revision", Json::text(format_object_id(&plan.target_rev))),
                ("change_id", Json::text(plan.target_change.id.render())),
                ("op_id", Json::text(format_object_id(op))),
                (
                    "updated",
                    Json::Number(u64::try_from(checkout_report.written.len()).unwrap_or(u64::MAX)),
                ),
                (
                    "removed",
                    Json::Number(u64::try_from(checkout_report.removed.len()).unwrap_or(u64::MAX)),
                ),
            ]),
        );
    }

    let change_id = plan.target_change.id.render();
    let change = prefix(&change_id, CHANGE_PREFIX);
    let rev = hex_prefix(plan.target_rev.digest(), HEX_PREFIX);
    match &plan.next_head {
        LocalHead::Attached(name) if plan.created_branch => {
            format!("switched to new branch {} ({change} {rev})\n", escape(name))
        }
        LocalHead::Attached(name) => {
            format!("switched to branch {} ({change} {rev})\n", escape(name))
        }
        LocalHead::Detached => {
            format!("HEAD is now detached at {change} {rev}\n")
        }
    }
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}
