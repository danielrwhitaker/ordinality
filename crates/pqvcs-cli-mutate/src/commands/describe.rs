//! `ord describe [-r REV] [-m MSG] [--force] [-n|--dry-run]` — update a
//! revision's description while preserving its `ChangeId` and replaying any
//! descendants onto the updated revision.

use std::collections::HashMap;
use std::io::{self, IsTerminal};

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::editor;
use super::integrate::{
    dedup_preserving_order, descendants_of, load_change, load_current_view, reachable_children,
    resolve_single, rev_prefix, topo_sort,
};
use super::rebase::replay_revision;
use super::reshape::{change_prefix, run_reshape, run_reshape_dry_run, ReshapePlan};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::tree::TreeCache;

/// Arguments of `ord describe`.
#[derive(Debug, Args)]
pub struct DescribeArgs {
    /// Revision to describe (default `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// New description for the revision.
    #[arg(short = 'm', long = "message", value_name = "TEXT")]
    pub message: Option<String>,
    /// Allow describe during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Show what describe would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// Updates the description of a revision (default `@`) and replays any
/// descendants onto the updated revision.
pub fn describe(args: &DescribeArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return describe_dry_run(args, ctx);
    }
    let key_store = crate::keys::device_key_store()?;
    describe_with_terminal(args, ctx, &key_store, io::stdin().is_terminal())
}

/// Test-only entrypoint allowing integration tests to exercise interactive TTY
/// prompting deterministically without allocating a platform PTY.
#[cfg(debug_assertions)]
pub fn describe_with_terminal_for_test(
    args: &DescribeArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
) -> Result<(), CliError> {
    describe_with_terminal(args, ctx, key_store, is_terminal)
}

fn describe_with_terminal(
    args: &DescribeArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
) -> Result<(), CliError> {
    if args.dry_run {
        return describe_dry_run(args, ctx);
    }
    let message = match &args.message {
        Some(msg) => msg.clone(),
        None if is_terminal => {
            let (editor_spec, template) = {
                let repo = ctx.open_repo(LockMode::Read)?;
                refuse_git_in_progress(&repo, args.force)?;
                let idx = super::open_index_read_only(&repo)?;
                let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
                let simulated_view = if idx.current_view().is_some() {
                    let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
                    scan.changed.map(|(view, _)| view)
                } else {
                    None
                };
                let view = match simulated_view {
                    Some(view) => view,
                    None => load_current_view(&overlay, &idx)?,
                };
                let rev_expr = args.revision.as_deref().unwrap_or("@");
                let target_id = resolve_single(&repo, &overlay, &idx, &view, rev_expr)?;
                let target_change = load_change(&overlay, &target_id)?;
                let template = describe_editor_template(&target_id, &target_change);
                (editor::resolve_editor_for_repo(&repo)?, template)
            };
            // `repo` and its read lock are dropped before spawning the editor.
            editor::prompt_message_with(&editor_spec, &template)?
        }
        None => {
            return Err(CliError::Integrate(
                "describe requires -m <MESSAGE> when not running on an interactive terminal"
                    .to_owned(),
            ));
        }
    };

    run_reshape(ctx, key_store, args.force, |repo, store, idx, view| {
        compute_describe(repo, store, idx, view, args, &message, false)
    })
}

fn describe_dry_run(args: &DescribeArgs, ctx: &RunContext) -> Result<(), CliError> {
    let preview_msg = args.message.as_deref().unwrap_or("");
    run_reshape_dry_run(ctx, args.force, "ord describe", |repo, store, idx, view| {
        compute_describe(repo, store, idx, view, args, preview_msg, true)
    })
}

fn describe_editor_template(target_id: &ObjectId, target_change: &Change) -> String {
    let existing = String::from_utf8_lossy(&target_change.description);
    let mut out = String::new();
    if !existing.is_empty() {
        out.push_str(&existing);
        if !existing.ends_with('\n') {
            out.push('\n');
        }
    }
    out.push_str(&format!(
        "\n# Please enter the new description for revision {} ({}).\n\
         # Lines starting with '#' will be ignored, and an empty message aborts.\n",
        change_prefix(&target_change.id),
        rev_prefix(target_id),
    ));
    out
}

fn compute_describe(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &DescribeArgs,
    message: &str,
    dry_run: bool,
) -> Result<ReshapePlan, CliError> {
    let hash_alg = repo.config().hash;
    let old_wc_change = load_change(store, &view.working_copy)?;
    let rev_expr = args.revision.as_deref().unwrap_or("@");
    let target_id = resolve_single(repo, store, idx, view, rev_expr)?;
    let target_change = load_change(store, &target_id)?;

    let children = reachable_children(store, view)?;
    let descendants = descendants_of([target_id.clone()], &children);
    let desc_order = topo_sort(store, &descendants)?;

    let now = SystemClock.now();
    let new_target = Change {
        id: target_change.id,
        parents: target_change.parents.clone(),
        predecessors: vec![target_id.clone()],
        tree: target_change.tree.clone(),
        description: message.as_bytes().to_vec(),
        time: now,
    };
    let new_target_id = store.put(&new_target.encode()?)?;

    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();

    rewritten.insert(target_id, new_target_id.clone());
    created.push(new_target_id.clone());

    let mut cache = TreeCache::new(store);
    for desc_id in &desc_order {
        let desc_change = load_change(store, desc_id)?;
        let new_parents = dedup_preserving_order(
            desc_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        let (new_id, conflicts) = replay_revision(
            &mut cache,
            hash_alg,
            desc_id,
            &desc_change,
            new_parents,
            now,
        )?;
        rewritten.insert(desc_id.clone(), new_id.clone());
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
    }

    let next_wc = rewritten
        .get(&view.working_copy)
        .cloned()
        .unwrap_or_else(|| view.working_copy.clone());
    let next_branches: Vec<(Vec<u8>, ObjectId)> = view
        .branches()
        .iter()
        .map(|(name, tip)| {
            let updated = rewritten.get(tip).cloned().unwrap_or_else(|| tip.clone());
            (name.clone(), updated)
        })
        .collect();
    let next_view = View::new_with_tags(next_wc.clone(), next_branches, view.tags().to_vec())?;
    let new_wc_change = load_change(store, &next_wc)?;

    let verb = if dry_run {
        "would describe"
    } else {
        "described"
    };
    let mut summary = format!(
        "{verb} {} ({})",
        change_prefix(&target_change.id),
        rev_prefix(&new_target_id),
    );
    if !message.is_empty() {
        summary.push_str(": ");
        summary.push_str(&escape(message.as_bytes()));
    }
    if !desc_order.is_empty() {
        summary.push_str(&format!(
            "\n{} {} {}",
            if dry_run { "would replay" } else { "replayed" },
            desc_order.len(),
            if desc_order.len() == 1 {
                "descendant"
            } else {
                "descendants"
            }
        ));
    }

    Ok(ReshapePlan {
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: new_wc_change.tree,
        next_view,
        created,
        summary,
        conflicted_revs,
    })
}
