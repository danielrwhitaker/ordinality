//! Native `ord bisect`: binary search revision history with local-only session
//! state and offline-verified signer / coding-agent run attribution.
//!
//! All session state lives in `.ord/bisect-state.json` (`pqvcs/bisect-state/v1`).
//! Nothing in `ord bisect` ever appends to `.ord/oplog`, writes to `.ord/objects`,
//! invokes `git bisect`, or creates `.git/BISECT_LOG`.

mod dag;
mod materialize;
mod state;

use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::process::Stdio;

use clap::{ArgAction, Args, Subcommand};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::KernelError;

use self::dag::{compute_plan, is_ancestor, BisectPlan, PlanOutcome};
use self::materialize::{materialize_tree_diff, materialize_tree_full, IsolatedDir};
use self::state::{BisectState, BisectStep, StepVerdict};
use super::integrate::{load_change, load_current_view, rev_prefix};
use super::log::{hex_prefix, prefix, print, read_workload, CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX};
use super::verify;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// JSON payload schema string for all `ord bisect --json` responses.
const BISECT_JSON_SCHEMA: &str = "pqvcs/bisect/v1";

/// Subcommands of `ord bisect`.
#[derive(Debug, Subcommand)]
pub enum BisectCommand {
    /// Start a bisect session between known good and bad revisions.
    Start(BisectStartArgs),
    /// Mark the current (or specified) revision as good.
    Good(BisectMarkArgs),
    /// Mark the current (or specified) revision as bad.
    Bad(BisectMarkArgs),
    /// Skip the current (or specified) revision(s).
    Skip(BisectSkipArgs),
    /// Run a command automatically on candidate revisions to isolate the culprit.
    Run(BisectRunArgs),
    /// Show the current bisect session bounds, progress, and step history.
    Status(BisectStatusArgs),
    /// End the bisect session and restore the original working-copy tree.
    Reset(BisectResetArgs),
}

/// Arguments of `ord bisect start`.
#[derive(Debug, Args)]
pub struct BisectStartArgs {
    /// Known-bad revision (default: `@`).
    #[arg(long, value_name = "REV")]
    pub bad: Option<String>,
    /// Known-good revision (may be repeated).
    #[arg(long, value_name = "REV", required = true, action = ArgAction::Append)]
    pub good: Vec<String>,
    /// Do not materialize the first candidate into the working copy (useful before `ord bisect run --isolated`).
    #[arg(long)]
    pub no_checkout: bool,
}

/// Arguments of `ord bisect good` and `ord bisect bad`.
#[derive(Debug, Args)]
pub struct BisectMarkArgs {
    /// Revision to mark (defaults to the current bisect candidate).
    #[arg(value_name = "REV")]
    pub revision: Option<String>,
}

/// Arguments of `ord bisect skip`.
#[derive(Debug, Args)]
pub struct BisectSkipArgs {
    /// Revision(s) to skip (defaults to the current bisect candidate).
    #[arg(value_name = "REV")]
    pub revisions: Vec<String>,
}

/// Arguments of `ord bisect run`.
#[derive(Debug, Args)]
pub struct BisectRunArgs {
    /// Materialize each candidate tree in a temporary directory without touching the active working copy.
    #[arg(long)]
    pub isolated: bool,
    /// Command and arguments to run for each candidate (pass after `--`).
    #[arg(
        value_name = "COMMAND",
        required = true,
        num_args = 1..,
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    pub command: Vec<OsString>,
}

/// Arguments of `ord bisect status`.
#[derive(Debug, Args)]
pub struct BisectStatusArgs {}

/// Arguments of `ord bisect reset`.
#[derive(Debug, Args)]
pub struct BisectResetArgs {}

/// Dispatches an `ord bisect` subcommand.
pub fn bisect(command: &BisectCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        BisectCommand::Start(args) => start(args, ctx),
        BisectCommand::Good(args) => mark(args, StepVerdict::Good, ctx),
        BisectCommand::Bad(args) => mark(args, StepVerdict::Bad, ctx),
        BisectCommand::Skip(args) => skip(args, ctx),
        BisectCommand::Run(args) => run_automated(args, ctx),
        BisectCommand::Status(_) => status(ctx),
        BisectCommand::Reset(_) => reset(ctx),
    }
}

#[derive(Debug, Clone)]
struct CandidateSummary {
    revision: String,
    revision_prefix: String,
    change_id: String,
    change_id_prefix: String,
    description: String,
}

#[derive(Debug, Clone)]
struct CulpritReport {
    revision: String,
    revision_prefix: String,
    change_id: String,
    change_id_prefix: String,
    description: String,
    signer_key_id: Option<String>,
    signer_key_prefix: Option<String>,
    run_id: Option<String>,
    run_id_prefix: Option<String>,
    workload: Option<String>,
    verified: bool,
    undo_hint: Option<String>,
}

#[derive(Debug, Clone)]
struct BisectOutput {
    action: &'static str,
    command_name: &'static str,
    active: bool,
    state_label: &'static str,
    original_revision: Option<String>,
    bad: Option<String>,
    good: Vec<String>,
    skipped: Vec<String>,
    current: Option<CandidateSummary>,
    remaining_candidates: usize,
    estimated_steps: u64,
    steps: Vec<BisectStep>,
    culprit: Option<CulpritReport>,
    ambiguous_candidates: Vec<String>,
}

fn start(args: &BisectStartArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    if BisectState::exists(&repo) {
        return Err(CliError::Bisect(
            "a bisect session is already in progress; your existing bisect state was kept; run 'ord bisect status' to inspect it or 'ord bisect reset' to end it".to_owned(),
        ));
    }

    let idx = super::open_index_read_only(&repo)?;
    let view = load_current_view(repo.store(), &idx)?;
    let current_change = load_change(repo.store(), &view.working_copy)?;

    ensure_clean_working_copy(&repo, &idx, &current_change)?;

    let bad_expr = args.bad.as_deref().unwrap_or("@");
    let bad = resolve_bisect_rev(&repo, &idx, &view, bad_expr)?;
    let mut good_list = Vec::with_capacity(args.good.len());
    for expr in &args.good {
        let rev = resolve_bisect_rev(&repo, &idx, &view, expr)?;
        if !good_list.contains(&rev) {
            good_list.push(rev);
        }
    }

    let good_set: HashSet<ObjectId> = good_list.iter().cloned().collect();
    let skipped_set = HashSet::new();
    let plan = compute_plan(repo.store(), &bad, &good_set, &skipped_set)?;

    let mut state = BisectState {
        original_revision: view.working_copy.clone(),
        original_tree: current_change.tree.clone(),
        checked_out_tree: current_change.tree.clone(),
        bad,
        good: good_list,
        skipped: Vec::new(),
        current: None,
        culprit: None,
        steps: Vec::new(),
    };

    apply_plan_to_state(&repo, &mut state, &plan, !args.no_checkout)?;
    state.save(&repo)?;

    let output = build_output(&repo, &idx, &state, &plan, "start", "bisect start")?;
    emit_output(&output, ctx)
}

fn mark(args: &BisectMarkArgs, verdict: StepVerdict, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut state = load_active_state(&repo)?;
    let idx = super::open_index_read_only(&repo)?;
    let view = load_current_view(repo.store(), &idx)?;

    let target = match args.revision.as_deref() {
        Some(expr) => resolve_bisect_rev(&repo, &idx, &view, expr)?,
        None => state.current.clone().ok_or_else(|| {
            CliError::Bisect(
                "no active bisect candidate to mark; your bisect state was kept; run 'ord bisect status' to view the result or 'ord bisect reset' to end the session".to_owned(),
            )
        })?,
    };

    apply_verdict(repo.store(), &mut state, target, verdict, None)?;
    let plan = compute_plan(
        repo.store(),
        &state.bad,
        &state.good_set(),
        &state.skipped_set(),
    )?;
    apply_plan_to_state(&repo, &mut state, &plan, true)?;
    state.save(&repo)?;

    let (action, cmd_name) = match verdict {
        StepVerdict::Good => ("good", "bisect good"),
        StepVerdict::Bad => ("bad", "bisect bad"),
        StepVerdict::Skip => ("skip", "bisect skip"),
    };
    let output = build_output(&repo, &idx, &state, &plan, action, cmd_name)?;
    emit_output(&output, ctx)
}

fn skip(args: &BisectSkipArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut state = load_active_state(&repo)?;
    let idx = super::open_index_read_only(&repo)?;
    let view = load_current_view(repo.store(), &idx)?;

    let targets = if args.revisions.is_empty() {
        let current = state.current.clone().ok_or_else(|| {
            CliError::Bisect(
                "no active bisect candidate to skip; your bisect state was kept; run 'ord bisect status' to view the result or 'ord bisect reset' to end the session".to_owned(),
            )
        })?;
        vec![current]
    } else {
        let mut resolved = Vec::with_capacity(args.revisions.len());
        for expr in &args.revisions {
            resolved.push(resolve_bisect_rev(&repo, &idx, &view, expr)?);
        }
        resolved
    };

    for target in targets {
        apply_verdict(repo.store(), &mut state, target, StepVerdict::Skip, None)?;
    }

    let plan = compute_plan(
        repo.store(),
        &state.bad,
        &state.good_set(),
        &state.skipped_set(),
    )?;
    apply_plan_to_state(&repo, &mut state, &plan, true)?;
    state.save(&repo)?;

    let output = build_output(&repo, &idx, &state, &plan, "skip", "bisect skip")?;
    emit_output(&output, ctx)
}

fn run_automated(args: &BisectRunArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (program, program_args) = args.command.split_first().ok_or_else(|| {
        CliError::Bisect(
            "bisect run requires a command after '--'; nothing was changed; pass a command such as 'ord bisect run -- cargo test'".to_owned(),
        )
    })?;

    loop {
        // Open repository under write lock to inspect state and prepare the candidate.
        let (candidate, work_dir, isolated_guard, finished_output) = {
            let repo = ctx.open_repo(LockMode::Write)?;
            let mut state = load_active_state(&repo)?;
            let idx = super::open_index_read_only(&repo)?;
            let plan = compute_plan(
                repo.store(),
                &state.bad,
                &state.good_set(),
                &state.skipped_set(),
            )?;

            match &plan.outcome {
                PlanOutcome::Culprit(_) | PlanOutcome::Ambiguous(_) => {
                    apply_plan_to_state(&repo, &mut state, &plan, false)?;
                    state.save(&repo)?;
                    let output = build_output(&repo, &idx, &state, &plan, "run", "bisect run")?;
                    (None, None, None, Some(output))
                }
                PlanOutcome::NextCandidate(cand) => {
                    let cand_change = load_change(repo.store(), cand)?;
                    let (run_dir, guard) = if args.isolated {
                        let iso = IsolatedDir::create()?;
                        materialize_tree_full(repo.store(), iso.path(), &cand_change.tree)?;
                        let dir = iso.path().to_path_buf();
                        (dir, Some(iso))
                    } else {
                        if state.checked_out_tree != cand_change.tree {
                            materialize_tree_diff(
                                repo.store(),
                                repo.root(),
                                &state.checked_out_tree,
                                &cand_change.tree,
                            )?;
                            state.checked_out_tree = cand_change.tree.clone();
                        }
                        state.current = Some(cand.clone());
                        state.save(&repo)?;
                        (repo.root().to_path_buf(), None)
                    };
                    (Some(cand.clone()), Some(run_dir), guard, None)
                }
            }
        };

        if let Some(output) = finished_output {
            return emit_output(&output, ctx);
        }

        let Some(candidate) = candidate else {
            return Err(CliError::Bisect(
                "internal bisect run state error".to_owned(),
            ));
        };
        let Some(work_dir) = work_dir else {
            return Err(CliError::Bisect(
                "internal bisect run directory error".to_owned(),
            ));
        };

        // Repository lock is dropped while the test command executes so the
        // command may invoke read-only `ord` subcommands if needed.
        let mut cmd = pqvcs_cli_core::executable::command_for_script(program, Some(&work_dir))
            .map_err(|source| {
                CliError::Bisect(format!(
                    "failed to execute bisect command '{}': {source}; your bisect state was kept; fix the command or run 'ord bisect reset'",
                    escape(program.as_encoded_bytes())
                ))
            })?;
        cmd.args(program_args)
            .env("ORD_BISECT_REVISION", candidate.render());
        if ctx.is_json() {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        }

        let status_result = cmd.status();
        drop(isolated_guard);
        let status = status_result.map_err(|source| {
            CliError::Bisect(format!(
                "failed to execute bisect command '{}': {source}; your bisect state was kept; fix the command or run 'ord bisect reset'",
                escape(program.as_encoded_bytes())
            ))
        })?;

        let Some(code) = status.code() else {
            return Err(CliError::Bisect(
                "bisect command was terminated by a signal; your bisect state was kept; run 'ord bisect status' to inspect progress or 'ord bisect reset' to end the session".to_owned(),
            ));
        };

        let verdict = classify_bisect_exit_code(code)?;

        let repo = ctx.open_repo(LockMode::Write)?;
        let mut state = load_active_state(&repo)?;
        apply_verdict(
            repo.store(),
            &mut state,
            candidate,
            verdict,
            Some(i64::from(code)),
        )?;
        let plan = compute_plan(
            repo.store(),
            &state.bad,
            &state.good_set(),
            &state.skipped_set(),
        )?;
        let checkout_next = !args.isolated;
        apply_plan_to_state(&repo, &mut state, &plan, checkout_next)?;
        state.save(&repo)?;

        if matches!(
            plan.outcome,
            PlanOutcome::Culprit(_) | PlanOutcome::Ambiguous(_)
        ) {
            let idx = super::open_index_read_only(&repo)?;
            let output = build_output(&repo, &idx, &state, &plan, "run", "bisect run")?;
            return emit_output(&output, ctx);
        }
    }
}

fn status(ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let Some(state) = BisectState::load(&repo)? else {
        let output = BisectOutput {
            action: "status",
            command_name: "bisect status",
            active: false,
            state_label: "inactive",
            original_revision: None,
            bad: None,
            good: Vec::new(),
            skipped: Vec::new(),
            current: None,
            remaining_candidates: 0,
            estimated_steps: 0,
            steps: Vec::new(),
            culprit: None,
            ambiguous_candidates: Vec::new(),
        };
        return emit_output(&output, ctx);
    };

    let idx = super::open_index_read_only(&repo)?;
    let plan = compute_plan(
        repo.store(),
        &state.bad,
        &state.good_set(),
        &state.skipped_set(),
    )?;
    let output = build_output(&repo, &idx, &state, &plan, "status", "bisect status")?;
    emit_output(&output, ctx)
}

fn reset(ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let state = load_active_state(&repo)?;

    if state.checked_out_tree != state.original_tree {
        materialize_tree_diff(
            repo.store(),
            repo.root(),
            &state.checked_out_tree,
            &state.original_tree,
        )?;
    }
    BisectState::remove(&repo)?;

    let output = BisectOutput {
        action: "reset",
        command_name: "bisect reset",
        active: false,
        state_label: "reset",
        original_revision: Some(state.original_revision.render()),
        bad: Some(state.bad.render()),
        good: state.good.iter().map(ObjectId::render).collect(),
        skipped: state.skipped.iter().map(ObjectId::render).collect(),
        current: None,
        remaining_candidates: 0,
        estimated_steps: 0,
        steps: state.steps,
        culprit: None,
        ambiguous_candidates: Vec::new(),
    };
    emit_output(&output, ctx)
}

fn load_active_state(repo: &Repo) -> Result<BisectState, CliError> {
    BisectState::load(repo)?.ok_or_else(|| {
        CliError::Bisect(
            "no bisect session is active; nothing was changed; run 'ord bisect start --bad <rev> --good <rev>' to start one".to_owned(),
        )
    })
}

fn resolve_bisect_rev(
    repo: &Repo,
    idx: &OpIndex,
    view: &View,
    expr: &str,
) -> Result<ObjectId, CliError> {
    revset::resolve_with(repo, repo.store(), idx, Some(view), expr)
}

fn ensure_clean_working_copy(
    repo: &Repo,
    idx: &OpIndex,
    current_change: &Change,
) -> Result<(), CliError> {
    // 1. Refuse if the working-copy tree has unresolved conflicts.
    let mut tree_cache = TreeCache::new(repo.store());
    let mut clean_trees = HashSet::new();
    if let Some(conflict_path) = tree_merge::first_conflict_path_with_cache(
        &mut tree_cache,
        &mut clean_trees,
        &current_change.tree,
    )? {
        return Err(CliError::Bisect(format!(
            "cannot start bisect with unresolved conflict at {}; your working copy was kept unchanged; run 'ord resolve --list' to resolve conflicts before starting bisect",
            escape(&conflict_path)
        )));
    }

    // 2. Refuse if the working copy has unsaved local edits (read-only scan via overlay).
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = scan_revision_with_store(repo, idx, &[], &overlay)?;
    if scan.changed.is_some() {
        return Err(CliError::Bisect(
            "cannot start bisect with unsaved local edits in the working copy; your files were kept unchanged; run 'ord save -m <message>' or 'ord restore' before starting bisect".to_owned(),
        ));
    }

    Ok(())
}

fn apply_verdict(
    store: &dyn pqvcs_kernel::store::ObjectStore,
    state: &mut BisectState,
    target: ObjectId,
    verdict: StepVerdict,
    exit_code: Option<i64>,
) -> Result<(), CliError> {
    match verdict {
        StepVerdict::Good => {
            if is_ancestor(store, &state.bad, &target)? {
                return Err(CliError::Bisect(format!(
                    "cannot mark {} as good because known bad revision {} is equal to or an ancestor of it; your bisect state was kept; check your revisions or run 'ord bisect reset'",
                    rev_prefix(&target),
                    rev_prefix(&state.bad),
                )));
            }
            state.add_good(target.clone());
        }
        StepVerdict::Bad => {
            for good in &state.good {
                if is_ancestor(store, &target, good)? {
                    return Err(CliError::Bisect(format!(
                        "cannot mark {} as bad because it is equal to or an ancestor of known good revision {}; your bisect state was kept; check your revisions or run 'ord bisect reset'",
                        rev_prefix(&target),
                        rev_prefix(good),
                    )));
                }
            }
            state.skipped.retain(|id| id != &target);
            state.bad = target.clone();
        }
        StepVerdict::Skip => {
            state.add_skipped(target.clone());
        }
    }
    state.steps.push(BisectStep {
        revision: target,
        verdict,
        exit_code,
    });
    Ok(())
}

fn apply_plan_to_state(
    repo: &Repo,
    state: &mut BisectState,
    plan: &BisectPlan,
    materialize_wc: bool,
) -> Result<(), CliError> {
    match &plan.outcome {
        PlanOutcome::NextCandidate(cand) => {
            state.current = Some(cand.clone());
            state.culprit = None;
            if materialize_wc {
                let change = load_change(repo.store(), cand)?;
                if state.checked_out_tree != change.tree {
                    materialize_tree_diff(
                        repo.store(),
                        repo.root(),
                        &state.checked_out_tree,
                        &change.tree,
                    )?;
                    state.checked_out_tree = change.tree;
                }
            }
        }
        PlanOutcome::Culprit(culprit) => {
            state.current = None;
            state.culprit = Some(culprit.clone());
        }
        PlanOutcome::Ambiguous(_) => {
            state.current = None;
            state.culprit = None;
        }
    }
    Ok(())
}

fn build_output(
    repo: &Repo,
    idx: &OpIndex,
    state: &BisectState,
    plan: &BisectPlan,
    action: &'static str,
    command_name: &'static str,
) -> Result<BisectOutput, CliError> {
    let (state_label, current, culprit, ambiguous_candidates) = match &plan.outcome {
        PlanOutcome::NextCandidate(cand) => (
            "in_progress",
            Some(summarize_candidate(repo, cand)?),
            None,
            Vec::new(),
        ),
        PlanOutcome::Culprit(culprit_rev) => (
            "isolated",
            None,
            Some(build_culprit_report(repo, idx, culprit_rev)?),
            Vec::new(),
        ),
        PlanOutcome::Ambiguous(rems) => (
            "ambiguous",
            None,
            None,
            rems.iter().map(ObjectId::render).collect(),
        ),
    };

    Ok(BisectOutput {
        action,
        command_name,
        active: true,
        state_label,
        original_revision: Some(state.original_revision.render()),
        bad: Some(state.bad.render()),
        good: state.good.iter().map(ObjectId::render).collect(),
        skipped: state.skipped.iter().map(ObjectId::render).collect(),
        current,
        remaining_candidates: plan.testable_candidates,
        estimated_steps: plan.estimated_steps,
        steps: state.steps.clone(),
        culprit,
        ambiguous_candidates,
    })
}

fn summarize_candidate(repo: &Repo, rev: &ObjectId) -> Result<CandidateSummary, CliError> {
    let change = load_change(repo.store(), rev)?;
    let change_id = change.id.render();
    let change_id_prefix = prefix(&change_id, CHANGE_PREFIX).to_owned();
    let revision = rev.render();
    let revision_prefix = hex_prefix(rev.digest(), HEX_PREFIX);
    let description = escape(&change.description);
    Ok(CandidateSummary {
        revision,
        revision_prefix,
        change_id,
        change_id_prefix,
        description,
    })
}

fn build_culprit_report(
    repo: &Repo,
    idx: &OpIndex,
    rev: &ObjectId,
) -> Result<CulpritReport, CliError> {
    let change = load_change(repo.store(), rev)?;
    let change_id = change.id.render();
    let change_id_prefix = prefix(&change_id, CHANGE_PREFIX).to_owned();
    let revision = rev.render();
    let revision_prefix = hex_prefix(rev.digest(), HEX_PREFIX);
    let description = escape(&change.description);

    let verified = verify::verify_repo(repo).is_ok();
    let (signer_key_id, signer_key_prefix, run_id, run_id_prefix, workload, undo_hint) =
        if let Some(op) = idx.creator(rev) {
            let key_full = hex::encode(op.signer.as_bytes());
            let key_pref = hex_prefix(op.signer.as_bytes(), HEX_PREFIX);
            if let Some(run_bytes) = &op.run {
                let run_full = hex::encode(run_bytes);
                let run_pref = hex_prefix(run_bytes, RUN_PREFIX);
                let wl =
                    lookup_workload(repo, idx, op.position, run_bytes)?.map(|bytes| escape(&bytes));
                let hint = format!("ord undo --run {run_pref}");
                (
                    Some(key_full),
                    Some(key_pref),
                    Some(run_full),
                    Some(run_pref),
                    wl,
                    Some(hint),
                )
            } else {
                (Some(key_full), Some(key_pref), None, None, None, None)
            }
        } else {
            (None, None, None, None, None, None)
        };

    Ok(CulpritReport {
        revision,
        revision_prefix,
        change_id,
        change_id_prefix,
        description,
        signer_key_id,
        signer_key_prefix,
        run_id,
        run_id_prefix,
        workload,
        verified,
        undo_hint,
    })
}

fn lookup_workload(
    repo: &Repo,
    idx: &OpIndex,
    position: usize,
    run: &[u8],
) -> Result<Option<Vec<u8>>, CliError> {
    let corrupt = || KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    };
    let record = idx.operation(position).map_err(|err| match err {
        KernelError::Io(source) => CliError::Kernel(KernelError::Io(source)),
        _ => corrupt().into(),
    })?;
    Ok(record
        .delegation
        .as_deref()
        .and_then(|named| read_workload(repo, run, named)))
}

fn emit_output(output: &BisectOutput, ctx: &RunContext) -> Result<(), CliError> {
    let rendered = if ctx.is_json() {
        render_json(output)
    } else {
        render_text(output)
    };
    print(&rendered, ctx)
}

fn render_text(out: &BisectOutput) -> String {
    let mut s = String::new();
    match out.state_label {
        "inactive" => {
            s.push_str("no bisect session is active\n");
        }
        "reset" => {
            if let Some(orig) = &out.original_revision {
                let _ = writeln!(
                    s,
                    "bisect reset: restored working copy to {} and removed {}",
                    short_rev_id(orig),
                    state::STATE_FILE
                );
            } else {
                let _ = writeln!(s, "bisect reset: removed {}", state::STATE_FILE);
            }
        }
        "isolated" => {
            if let Some(culprit) = &out.culprit {
                let _ = writeln!(
                    s,
                    "first bad revision: {} (change {})",
                    culprit.revision_prefix, culprit.change_id_prefix
                );
                let _ = writeln!(s, "  revision: {}", culprit.revision);
                let _ = writeln!(s, "  change: {}", culprit.change_id);
                if !culprit.description.is_empty() {
                    let _ = writeln!(s, "  description: {}", culprit.description);
                }
                if let Some(key) = &culprit.signer_key_id {
                    let _ = writeln!(
                        s,
                        "  signer: {} (verified: {})",
                        key,
                        if culprit.verified { "yes" } else { "no" }
                    );
                }
                if let Some(run_id) = &culprit.run_id {
                    if let Some(wl) = &culprit.workload {
                        let _ = writeln!(s, "  agent run: {run_id} (workload: {wl})");
                    } else {
                        let _ = writeln!(s, "  agent run: {run_id}");
                    }
                }
                if let Some(hint) = &culprit.undo_hint {
                    let _ = writeln!(s, "  hint: run '{hint}' after 'ord bisect reset'");
                }
                s.push_str("run 'ord bisect reset' to return to your original working copy\n");
            }
        }
        "ambiguous" => {
            let _ = writeln!(
                s,
                "bisect cannot narrow further: all remaining testable candidates were skipped ({} possible culprit revisions):",
                out.ambiguous_candidates.len()
            );
            for rev in &out.ambiguous_candidates {
                let _ = writeln!(s, "  {}", short_rev_id(rev));
            }
            s.push_str("run 'ord bisect reset' to return to your original working copy\n");
        }
        _ => {
            if out.action == "status" {
                s.push_str("bisect session in progress\n");
                if let Some(orig) = &out.original_revision {
                    let _ = writeln!(s, "  original: {}", short_rev_id(orig));
                }
                if let Some(bad) = &out.bad {
                    let _ = writeln!(s, "  bad: {}", short_rev_id(bad));
                }
                if !out.good.is_empty() {
                    let joined: Vec<String> = out.good.iter().map(|g| short_rev_id(g)).collect();
                    let _ = writeln!(s, "  good: {}", joined.join(", "));
                }
                if !out.skipped.is_empty() {
                    let joined: Vec<String> = out.skipped.iter().map(|k| short_rev_id(k)).collect();
                    let _ = writeln!(s, "  skipped: {}", joined.join(", "));
                }
            }
            if let Some(curr) = &out.current {
                let desc = if curr.description.is_empty() {
                    "(no description)"
                } else {
                    curr.description.as_str()
                };
                let _ = writeln!(
                    s,
                    "bisecting: {} testable {} left (~{} {} remaining)",
                    out.remaining_candidates,
                    if out.remaining_candidates == 1 {
                        "revision"
                    } else {
                        "revisions"
                    },
                    out.estimated_steps,
                    if out.estimated_steps == 1 {
                        "step"
                    } else {
                        "steps"
                    },
                );
                let _ = writeln!(
                    s,
                    "testing {} (change {}): {desc}",
                    curr.revision_prefix, curr.change_id_prefix
                );
            }
        }
    }
    s
}

fn short_rev_id(rendered: &str) -> String {
    let hex_part = rendered
        .split_once(':')
        .map_or(rendered, |(_, digest)| digest);
    prefix(hex_part, HEX_PREFIX).to_owned()
}

fn render_json(out: &BisectOutput) -> String {
    let current_json = match &out.current {
        Some(c) => Json::Object(vec![
            ("revision", Json::text(&c.revision)),
            ("revision_prefix", Json::text(&c.revision_prefix)),
            ("change_id", Json::text(&c.change_id)),
            ("change_id_prefix", Json::text(&c.change_id_prefix)),
            ("description", Json::text(&c.description)),
        ]),
        None => Json::Null,
    };

    let culprit_json = match &out.culprit {
        Some(c) => Json::Object(vec![
            ("revision", Json::text(&c.revision)),
            ("revision_prefix", Json::text(&c.revision_prefix)),
            ("change_id", Json::text(&c.change_id)),
            ("change_id_prefix", Json::text(&c.change_id_prefix)),
            ("description", Json::text(&c.description)),
            ("signer_key_id", Json::opt_text(c.signer_key_id.as_deref())),
            (
                "signer_key_prefix",
                Json::opt_text(c.signer_key_prefix.as_deref()),
            ),
            ("run_id", Json::opt_text(c.run_id.as_deref())),
            ("run_id_prefix", Json::opt_text(c.run_id_prefix.as_deref())),
            ("workload", Json::opt_text(c.workload.as_deref())),
            ("verified", Json::Bool(c.verified)),
            ("undo_hint", Json::opt_text(c.undo_hint.as_deref())),
        ]),
        None => Json::Null,
    };

    let steps_json: Vec<Json> = out
        .steps
        .iter()
        .map(|step| {
            Json::Object(vec![
                ("revision", Json::text(step.revision.render())),
                ("verdict", Json::text(step.verdict.as_str())),
                (
                    "exit_code",
                    match step.exit_code {
                        Some(code) => Json::Signed(code),
                        None => Json::Null,
                    },
                ),
            ])
        })
        .collect();

    let payload = Json::Object(vec![
        ("schema", Json::text(BISECT_JSON_SCHEMA)),
        ("action", Json::text(out.action)),
        ("active", Json::Bool(out.active)),
        ("state", Json::text(out.state_label)),
        (
            "original_revision",
            Json::opt_text(out.original_revision.as_deref()),
        ),
        ("bad", Json::opt_text(out.bad.as_deref())),
        (
            "good",
            Json::Array(out.good.iter().map(Json::text).collect()),
        ),
        (
            "skipped",
            Json::Array(out.skipped.iter().map(Json::text).collect()),
        ),
        ("current", current_json),
        (
            "remaining_candidates",
            Json::Number(u64::try_from(out.remaining_candidates).unwrap_or(u64::MAX)),
        ),
        ("estimated_steps", Json::Number(out.estimated_steps)),
        ("steps", Json::Array(steps_json)),
        ("culprit", culprit_json),
        (
            "ambiguous_candidates",
            Json::Array(out.ambiguous_candidates.iter().map(Json::text).collect()),
        ),
    ]);

    json::success(out.command_name, payload)
}

/// Classifies a subprocess exit code for `ord bisect run`.
///
/// Preserves POSIX `git bisect run` conventions (`0` = Good, `125` = Skip,
/// `1..=127` = Bad, `128..=255` = abort) while treating negative Windows
/// NTSTATUS crash codes (`< 0`, such as `0xC0000005`) as Bad instead of
/// aborting the bisect session.
fn classify_bisect_exit_code(code: i32) -> Result<StepVerdict, CliError> {
    match code {
        0 => Ok(StepVerdict::Good),
        125 => Ok(StepVerdict::Skip),
        1..=127 | i32::MIN..=-1 => Ok(StepVerdict::Bad),
        128..=255 => Err(CliError::Bisect(format!(
            "bisect command exited with abort code {code} (128..=255); your bisect state was kept; run 'ord bisect status' to inspect progress or 'ord bisect reset' to end the session"
        ))),
        256.. => Err(CliError::Bisect(format!(
            "bisect command exited with abort code {code} (>= 128); your bisect state was kept; run 'ord bisect status' to inspect progress or 'ord bisect reset' to end the session"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_bisect_exit_code_handles_posix_and_negative_windows_crash_codes() {
        assert_eq!(classify_bisect_exit_code(0).unwrap(), StepVerdict::Good);
        assert_eq!(classify_bisect_exit_code(125).unwrap(), StepVerdict::Skip);
        for bad_code in [1, 2, 124, 126, 127] {
            assert_eq!(
                classify_bisect_exit_code(bad_code).unwrap(),
                StepVerdict::Bad,
                "expected Bad for {bad_code}"
            );
        }

        // Negative Windows NTSTATUS crash codes (e.g. STATUS_ACCESS_VIOLATION 0xC0000005).
        let access_violation = i32::from_ne_bytes(0xC000_0005_u32.to_ne_bytes());
        let stack_overflow = i32::from_ne_bytes(0xC000_00FD_u32.to_ne_bytes());
        for crash_code in [-1, access_violation, stack_overflow, i32::MIN] {
            assert_eq!(
                classify_bisect_exit_code(crash_code).unwrap(),
                StepVerdict::Bad,
                "expected Bad for negative Windows crash code {crash_code}"
            );
        }

        // POSIX abort range 128..=255 must abort with an accurate message.
        for abort_code in [128, 130, 139, 255] {
            let err = classify_bisect_exit_code(abort_code).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains(&format!("abort code {abort_code} (128..=255)")),
                "unexpected abort message for {abort_code}: {msg}"
            );
        }

        // Codes above 255 also abort without misreporting negative codes.
        let err = classify_bisect_exit_code(256).unwrap_err();
        assert!(err.to_string().contains("abort code 256"), "{err}");
    }
}
