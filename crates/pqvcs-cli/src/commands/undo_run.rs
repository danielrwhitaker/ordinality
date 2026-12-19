//! `ord undo --run PREFIX [--yes]` (Requirement 14).
//!
//! The command previews the file-level effect of reversing one Agent_Run,
//! applies it only after the required confirmation, and records it as a
//! forward undo-by-agent-run Operation. Device-signed Operations interleaved
//! in the run stay untouched, except the Device-signed run closed Operation,
//! which the requirement counts as part of the run.

use std::collections::BTreeMap;
use std::env;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::commands::agent::{changed_by_run, resolve_run, run_end};
use crate::commands::save::print_snapshot_warnings;
use crate::commands::undo::UndoArgs;
use crate::display::escape;
use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, IndexedOp, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::merge::{self, MergeOutcome};
use crate::wc::state::Entry;
use crate::wc::tree::{build_tree, flatten, EmptyDirs};

/// A Tree's entries by `/`-separated path, with ordinary directories expanded.
type FlatTree = BTreeMap<Vec<u8>, Entry>;

/// What the undo will do to one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Put the before-run entry back over the after-run entry.
    Revert,
    /// Remove a path the run added.
    Remove,
    /// Restore a path the run removed.
    Restore,
    /// Cleanly 3-way merge non-overlapping text edits from before and current.
    Merge,
    /// Keep both sides in a Conflict object because later work touched the path.
    Conflict,
    /// Refuse the undo because the current entry is already a Conflict.
    Refuse,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Revert => "revert",
            Self::Remove => "remove",
            Self::Restore => "restore",
            Self::Merge => "merge",
            Self::Conflict => "conflict",
            Self::Refuse => "refusing",
        }
    }
}

/// One preview line and the entries needed to apply it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Plan {
    path: Vec<u8>,
    action: Action,
    before: Option<Entry>,
    after: Option<Entry>,
    current: Option<Entry>,
    /// Merged file bytes computed during `prepare` for `Action::Merge`.
    /// Stored in the object store only in `build_target` after confirmation.
    merged: Option<Vec<u8>>,
}

/// Everything computed before confirmation. Nothing in it owns a repository
/// lock or borrows the operation index.
#[derive(Debug)]
struct Prepared {
    start: IndexedOp,
    run_hex: String,
    plans: Vec<Plan>,
    current_view: View,
    current_change: Change,
    current_flat: FlatTree,
}

/// The stored target Revision, ready for the checkout marker and Operation.
#[derive(Debug)]
struct Target {
    tree: ObjectId,
    revision: ObjectId,
    view: View,
    has_non_text_conflict: bool,
}

/// Reverts one agent run's file changes, keeping later work.
pub fn undo_run(args: &UndoArgs) -> Result<(), CliError> {
    if args.dry_run {
        return undo_run_dry_run(args);
    }
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    crate::commands::undo::refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;

    // Requirement 8.1 comes first even though the undo-by-run design lists
    // run lookup first: recovery, dead-run closure and the automatic Snapshot
    // are every writing command's first repository changes.
    let report = crate::commands::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    let prepared =
        prepare(&repo, &idx, args).map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if prepared.plans.is_empty() {
        let text = format!("nothing to undo for run {}\n", prepared.run_hex);
        return write_stdout(&text).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
    }
    let preview = render_preview(&prepared.plans);
    if let Err(e) = write_stdout(&preview) {
        return Err(after_snapshot(snapshot_op.as_ref(), e));
    }
    if let Some(plan) = prepared
        .plans
        .iter()
        .find(|plan| plan.action == Action::Refuse)
    {
        return Err(after_snapshot(
            snapshot_op.as_ref(),
            CliError::UndoRunExistingConflict {
                path: escape(&plan.path),
            },
        ));
    }
    let confirmed = confirm(args.yes).map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if !confirmed {
        return Ok(());
    }

    let target =
        build_target(&repo, &prepared).map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    checkout::begin(&repo, &prepared.current_change.tree, &target.tree)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::UNDO_RUN,
        &target.view,
        std::slice::from_ref(&target.revision),
        Some(&prepared.start.op_id),
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let checkout_report = checkout::checkout(
        &repo,
        &mut idx,
        &signer,
        &prepared.current_change.tree,
        &target.tree,
    )
    .map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })?;

    let text = render_done(&prepared, &target, &checkout_report);
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord undo --run <prefix> --dry-run`. Opens under the
/// shared lock and never calls `commands::prepare`, `confirm`, or mutates
/// `.sor/oplog` or the working copy.
fn undo_run_dry_run(args: &UndoArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Read)?;
    let idx = super::log::open_index(&repo)?;
    let prepared = prepare(&repo, &idx, args)?;
    if prepared.plans.is_empty() {
        let text = format!("nothing to undo for run {}\n", prepared.run_hex);
        return write_stdout(&text);
    }
    let preview = render_preview(&prepared.plans);
    write_stdout(&preview)?;
    if let Some(plan) = prepared
        .plans
        .iter()
        .find(|plan| plan.action == Action::Refuse)
    {
        return Err(CliError::UndoRunExistingConflict {
            path: escape(&plan.path),
        });
    }
    Ok(())
}

/// Resolves the run, computes its before and after Trees, and plans every
/// path change. This function reads objects only; nothing is written.
fn prepare(repo: &Repo, idx: &OpIndex, args: &UndoArgs) -> Result<Prepared, CliError> {
    let prefix = args
        .run
        .as_deref()
        .ok_or(CliError::Kernel(KernelError::InvalidParams(
            "undo --run needs a run prefix",
        )))?;
    let start = resolve_run(idx, prefix)?.clone();
    let end = run_end(idx, &start).clone();
    let changed = changed_by_run(repo, idx, &start, &end)?;

    let before_view = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let (before_tree, before) = flat_view_and_tree(repo, before_view)?;
    let (after_tree, after) = flat_view_and_tree(repo, &end.output_view)?;
    let current_view_id =
        idx.current_view()
            .ok_or(CliError::Kernel(KernelError::InvalidParams(
                "undo --run needs the init operation first",
            )))?;
    let current_view = load_view(repo, current_view_id)?;
    let current_change = load_change(repo, &current_view.working_copy)?;
    let current_flat = load_flat(repo, &current_change.tree)?;

    let mut plans = Vec::new();
    for path in &changed {
        let before_entry = before.get(path).cloned();
        let after_entry = after.get(path).cloned();
        if before_entry == after_entry {
            continue;
        }
        let mut current_entry = current_flat.get(path).cloned();
        // Flattening omits a non-empty directory, so a path absent before the
        // run and a directory there now both read as no entry. Only a genuine
        // match is already reverted; a later directory is a shape change that
        // the collision planner must see.
        if current_entry.is_none()
            && before_entry.is_none()
            && has_descendant(&current_flat, path)
            && !has_descendant(&before, path)
        {
            current_entry = entry_at(repo.store(), &current_change.tree, path)?;
        }
        if current_entry == before_entry {
            continue;
        }
        let (action, merged) = if current_entry
            .as_ref()
            .is_some_and(|entry| entry.kind == EntryKind::Conflict)
        {
            (Action::Refuse, None)
        } else if current_entry == after_entry {
            let act = match (&before_entry, &after_entry) {
                (None, Some(_)) => Action::Remove,
                (Some(_), None) => Action::Restore,
                _ => Action::Revert,
            };
            (act, None)
        } else if let Some(merged_bytes) = try_merge_text_entries(
            repo.store(),
            current_entry.as_ref(),
            after_entry.as_ref(),
            before_entry.as_ref(),
        )? {
            (Action::Merge, Some(merged_bytes))
        } else {
            (Action::Conflict, None)
        };
        plans.push(Plan {
            path: path.clone(),
            action,
            before: before_entry,
            after: after_entry,
            current: current_entry,
            merged,
        });
    }

    // Collapsing can replace a refused child with one conflict at a parent
    // whose current entry is a directory, so keep the refusals separately.
    let refused: Vec<Plan> = plans
        .iter()
        .filter(|plan| plan.action == Action::Refuse)
        .cloned()
        .collect();
    let mut plans = collapse_collisions(
        repo,
        plans,
        &before_tree,
        &after_tree,
        &current_change.tree,
        &current_flat,
    )?;
    for plan in &mut plans {
        if plan
            .current
            .as_ref()
            .is_some_and(|entry| entry.kind == EntryKind::Conflict)
        {
            plan.action = Action::Refuse;
        }
    }
    for plan in refused {
        if !plans.iter().any(|kept| kept.path == plan.path) {
            plans.push(plan);
        }
    }
    plans.sort_by(|left, right| left.path.cmp(&right.path));
    let run_hex = start
        .run
        .as_deref()
        .map(hex::encode)
        .unwrap_or_else(|| prefix.to_owned());
    Ok(Prepared {
        start,
        run_hex,
        plans,
        current_view,
        current_change,
        current_flat,
    })
}

/// The root Tree Object_ID and flattened entries of a View.
fn flat_view_and_tree(repo: &Repo, view_id: &ObjectId) -> Result<(ObjectId, FlatTree), CliError> {
    let view = load_view(repo, view_id)?;
    let change = load_change(repo, &view.working_copy)?;
    let flat = load_flat(repo, &change.tree)?;
    Ok((change.tree, flat))
}

/// True when `path` is strictly below `ancestor` in a `/`-separated Tree.
fn is_descendant(path: &[u8], ancestor: &[u8]) -> bool {
    path.len() > ancestor.len()
        && path.starts_with(ancestor)
        && path.get(ancestor.len()) == Some(&b'/')
}

fn descendant_prefix(path: &[u8]) -> Vec<u8> {
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    prefix
}

fn remove_at_and_below(flat: &mut FlatTree, path: &[u8]) {
    flat.remove(path);
    let prefix = descendant_prefix(path);
    let below: Vec<Vec<u8>> = flat
        .range((
            std::ops::Bound::Included(prefix.clone()),
            std::ops::Bound::Unbounded,
        ))
        .take_while(|(other, _)| other.starts_with(&prefix))
        .map(|(other, _)| other.clone())
        .collect();
    for other in below {
        flat.remove(&other);
    }
}

fn has_descendant(flat: &FlatTree, path: &[u8]) -> bool {
    let prefix = descendant_prefix(path);
    flat.range((
        std::ops::Bound::Included(prefix.clone()),
        std::ops::Bound::Unbounded,
    ))
    .next()
    .is_some_and(|(other, _)| other.starts_with(&prefix))
}

/// The exact entry at a path in a hierarchical Tree, including a non-empty
/// Directory entry. Flattening omits those directories, while collision
/// reporting needs their already-stored subtree Object_IDs.
fn entry_at(
    store: &dyn ObjectStore,
    root: &ObjectId,
    path: &[u8],
) -> Result<Option<Entry>, CliError> {
    let mut tree = Tree::decode(&store.get(root)?).map_err(KernelError::from)?;
    let mut rest = path;
    loop {
        let cut = rest.iter().position(|&b| b == b'/');
        let name = match cut {
            Some(cut) => rest.get(..cut).unwrap_or_default(),
            None => rest,
        };
        let Some(entry) = tree.get(name) else {
            return Ok(None);
        };
        let Some(cut) = cut else {
            return Ok(Some(Entry {
                kind: entry.kind,
                target: entry.target.clone(),
            }));
        };
        if entry.kind != EntryKind::Directory {
            return Ok(None);
        }
        tree = Tree::decode(&store.get(&entry.target)?).map_err(KernelError::from)?;
        rest = rest.get(cut.saturating_add(1)..).unwrap_or_default();
    }
}

fn apply_shape(flat: &mut FlatTree, path: &[u8], entry: Option<Entry>) {
    remove_at_and_below(flat, path);
    if let Some(entry) = entry {
        flat.insert(path.to_vec(), entry);
    }
}

fn shape_entry(plan: &Plan) -> Option<Entry> {
    match plan.action {
        Action::Revert | Action::Remove | Action::Restore => plan.before.clone(),
        Action::Merge => plan.current.clone(),
        Action::Conflict => plan
            .after
            .as_ref()
            .or(plan.current.as_ref())
            .or(plan.before.as_ref())
            .map(|entry| Entry {
                kind: EntryKind::Conflict,
                target: entry.target.clone(),
            }),
        Action::Refuse => plan.current.clone(),
    }
}

/// Attempts a pure-Rust line-level 3-way merge when `current`, `after` (base),
/// and `before` (other) are all present text files (`File` or `Executable`)
/// with identical `EntryKind`. Reads from `store` only; writes nothing.
fn try_merge_text_entries(
    store: &dyn ObjectStore,
    current: Option<&Entry>,
    after: Option<&Entry>,
    before: Option<&Entry>,
) -> Result<Option<Vec<u8>>, CliError> {
    let (Some(cur), Some(aft), Some(bef)) = (current, after, before) else {
        return Ok(None);
    };
    if cur.kind != aft.kind
        || cur.kind != bef.kind
        || !matches!(cur.kind, EntryKind::File | EntryKind::Executable)
    {
        return Ok(None);
    }
    let cur_bytes = read_file(store, &cur.target)?;
    let aft_bytes = read_file(store, &aft.target)?;
    let bef_bytes = read_file(store, &bef.target)?;
    if !(merge::is_utf8_text(&cur_bytes)
        && merge::is_utf8_text(&aft_bytes)
        && merge::is_utf8_text(&bef_bytes))
    {
        return Ok(None);
    }
    match merge::merge_text(&cur_bytes, &aft_bytes, &bef_bytes) {
        MergeOutcome::Clean(merged) => Ok(Some(merged)),
        MergeOutcome::Conflict(_) => Ok(None),
    }
}

/// Replaces colliding file/directory shapes by one conflict at their shallowest
/// common path. Without this, a planned entry at `x` and the current entries
/// below `x` (or the reverse) cannot coexist in one canonical Tree, and the
/// whole undo would fail after confirmation.
fn collapse_collisions(
    repo: &Repo,
    mut plans: Vec<Plan>,
    before_tree: &ObjectId,
    after_tree: &ObjectId,
    current_tree: &ObjectId,
    current_flat: &FlatTree,
) -> Result<Vec<Plan>, CliError> {
    loop {
        let mut tentative = current_flat.clone();
        for plan in &plans {
            // Detection must see the collision a plain restore or a per-path
            // conflict would cause. A conflict whose current side is already
            // the directory replaces that whole subtree in the final Tree, so
            // applying one removes everything below it here.
            let owns_subtree = plan.action == Action::Conflict
                && plan
                    .current
                    .as_ref()
                    .is_some_and(|entry| entry.kind == EntryKind::Directory);
            if owns_subtree {
                apply_shape(&mut tentative, &plan.path, shape_entry(plan));
            } else {
                match shape_entry(plan) {
                    Some(entry) => {
                        tentative.insert(plan.path.clone(), entry);
                    }
                    None => {
                        tentative.remove(&plan.path);
                    }
                }
            }
        }
        let collision = tentative
            .keys()
            .filter(|path| has_descendant(&tentative, path))
            .min()
            .cloned();
        let Some(path) = collision else {
            return Ok(plans);
        };
        plans.retain(|plan| plan.path != path && !is_descendant(&plan.path, &path));
        plans.push(Plan {
            before: entry_at(repo.store(), before_tree, &path)?,
            after: entry_at(repo.store(), after_tree, &path)?,
            current: entry_at(repo.store(), current_tree, &path)?,
            path,
            action: Action::Conflict,
            merged: None,
        });
        plans.sort_by(|left, right| left.path.cmp(&right.path));
    }
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_flat(repo: &Repo, tree: &ObjectId) -> Result<FlatTree, CliError> {
    let root = Tree::decode(&repo.store().get(tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(repo.store(), &root, &mut flat, None, EmptyDirs::Keep)?;
    Ok(flat)
}

/// The preview: one line per path and totals, with every path escaped
/// (Requirement 18.3).
fn render_preview(plans: &[Plan]) -> String {
    let mut out = String::new();
    for plan in plans {
        if plan.action == Action::Refuse {
            out.push_str("refusing ");
            out.push_str(&escape(&plan.path));
            out.push_str(
                ": current entry is already a conflict; resolve it, then run 'ord save'\n",
            );
            continue;
        }
        out.push_str(plan.action.name());
        out.push(' ');
        out.push_str(&escape(&plan.path));
        out.push('\n');
    }
    if plans.iter().any(|plan| plan.action == Action::Refuse) {
        out.push_str("undo refused; no changes will be applied\n");
        return out;
    }
    let count = |action| plans.iter().filter(|plan| plan.action == action).count();
    let total = plans.len();
    let merge_count = count(Action::Merge);
    let path_word = if total == 1 { "path" } else { "paths" };
    if merge_count == 0 {
        out.push_str(&format!(
            "{total} {path_word} to undo: {} revert, {} remove, {} restore, {} conflict\n",
            count(Action::Revert),
            count(Action::Remove),
            count(Action::Restore),
            count(Action::Conflict),
        ));
    } else {
        out.push_str(&format!(
            "{total} {path_word} to undo: {} revert, {} remove, {} restore, {merge_count} merge, {} conflict\n",
            count(Action::Revert),
            count(Action::Remove),
            count(Action::Restore),
            count(Action::Conflict),
        ));
    }
    out
}

/// The confirmation rule (Requirement 14.2). On a terminal the answer must be
/// `y` or `yes`; anything else is a safe decline. Off a terminal only `--yes`
/// authorizes the change.
fn confirm(yes: bool) -> Result<bool, CliError> {
    let terminal = io::stdin().is_terminal();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    confirm_in(&mut input, &mut output, terminal, yes)
}

fn confirm_in(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    terminal: bool,
    yes: bool,
) -> Result<bool, CliError> {
    if yes {
        return Ok(true);
    }
    if !terminal {
        return Err(CliError::NeedsYes);
    }
    output
        .write_all(b"Undo these changes? [y/N] ")
        .and_then(|()| output.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })?;
    let mut answer = String::new();
    input
        .read_line(&mut answer)
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard input>"),
            source,
        })?;
    let accepted = matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
    if !accepted {
        output
            .write_all(b"not undoing; no changes applied\n")
            .and_then(|()| output.flush())
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard output>"),
                source,
            })?;
    }
    Ok(accepted)
}

/// Builds the result Tree and the new Working_Copy Revision. This runs only
/// after confirmation; before that the preview writes no objects.
fn build_target(repo: &Repo, prepared: &Prepared) -> Result<Target, CliError> {
    let mut target_flat = prepared.current_flat.clone();
    let mut has_non_text_conflict = false;
    for plan in &prepared.plans {
        match plan.action {
            Action::Conflict => {
                let conflict = Conflict {
                    origin: ConflictOrigin::UndoRun,
                    base: conflict_side(plan.after.as_ref())?,
                    current: conflict_side(plan.current.as_ref())?,
                    other: conflict_side(plan.before.as_ref())?,
                };
                if !crate::wc::conflict::classify(repo.store(), &conflict)?.is_text() {
                    has_non_text_conflict = true;
                }
                let id = repo.store().put(&conflict.encode()?)?;
                apply_shape(
                    &mut target_flat,
                    &plan.path,
                    Some(Entry {
                        kind: EntryKind::Conflict,
                        target: id,
                    }),
                );
            }
            Action::Merge => {
                let bytes =
                    plan.merged
                        .as_deref()
                        .ok_or(CliError::Kernel(KernelError::InvalidParams(
                            "merge plan is missing merged content",
                        )))?;
                let kind = plan
                    .current
                    .as_ref()
                    .map(|entry| entry.kind)
                    .unwrap_or(EntryKind::File);
                let id = store_file(
                    repo.store(),
                    repo.config().hash,
                    bytes,
                    &ChunkerParams::default(),
                )?;
                apply_shape(
                    &mut target_flat,
                    &plan.path,
                    Some(Entry { kind, target: id }),
                );
            }
            Action::Revert | Action::Remove | Action::Restore => {
                apply_shape(&mut target_flat, &plan.path, plan.before.clone());
            }
            Action::Refuse => {
                return Err(CliError::UndoRunExistingConflict {
                    path: escape(&plan.path),
                });
            }
        }
    }
    let tree = build_tree(repo.store(), &target_flat)?;
    let revision_change = Change {
        id: prepared.current_change.id,
        parents: prepared.current_change.parents.clone(),
        predecessors: vec![prepared.current_view.working_copy.clone()],
        tree: tree.clone(),
        description: prepared.current_change.description.clone(),
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&revision_change.encode()?)?;
    let view = View::new(revision.clone(), prepared.current_view.branches().to_vec())?;
    Ok(Target {
        tree,
        revision,
        view,
        has_non_text_conflict,
    })
}

/// A Conflict side for an entry. The format forbids nested kind-conflict
/// sides, so meeting an existing conflict is a clean error rather than a
/// lossy encoding.
fn conflict_side(entry: Option<&Entry>) -> Result<ConflictSide, CliError> {
    match entry {
        None => Ok(ConflictSide::absent()),
        Some(entry) if entry.kind != EntryKind::Conflict => {
            Ok(ConflictSide::entry(entry.kind, entry.target.clone()))
        }
        Some(_) => Err(CliError::Kernel(KernelError::InvalidParams(
            "can't make a conflict side from an existing conflict entry",
        ))),
    }
}

/// What happened, including Checkout's recovery and follow-up information.
fn render_done(prepared: &Prepared, target: &Target, report: &checkout::CheckoutReport) -> String {
    let mut out = format!("undid agent run {}\n", prepared.run_hex);
    if prepared
        .plans
        .iter()
        .any(|plan| plan.action == Action::Conflict)
    {
        if target.has_non_text_conflict {
            out.push_str(
                "conflicts recorded; inspect with 'ord resolve --list' and resolve with 'ord resolve --take <side> <path>', then run 'ord save'\n",
            );
        } else {
            out.push_str("conflict files written; edit them, then run 'ord save'\n");
        }
    }
    for rescue in &report.rescues {
        let change: String = rescue.change.render().chars().take(8).collect();
        out.push_str(&format!(
            "rescued {} files into {change}\n",
            rescue.paths.len()
        ));
    }
    for path in &report.unmaterialized {
        out.push_str("unmaterialized ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    for path in &report.pending {
        out.push_str("pending ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    out
}

fn write_stdout(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })
}

fn corrupt(position: usize) -> CliError {
    KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    }
    .into()
}

/// The short form errors print for an Operation ID.
fn id_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

/// An error from before the undo was appended, naming the Snapshot the
/// command's preparation recorded, if any (Requirement 18.4).
fn after_snapshot(snapshot: Option<&ObjectId>, error: CliError) -> CliError {
    match snapshot {
        Some(op) => CliError::RecordedThenFailed {
            op: id_prefix(op),
            source: Box::new(error),
        },
        None => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_decline_does_not_authorize() {
        let mut input = io::Cursor::new(b"n\n".to_vec());
        let mut output = Vec::new();
        let confirmed = confirm_in(&mut input, &mut output, true, false).unwrap();
        assert!(!confirmed);
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("Undo these changes? [y/N]"));
        assert!(text.contains("not undoing; no changes applied"));
    }

    #[test]
    fn terminal_yes_authorizes() {
        let mut input = io::Cursor::new(b"yes\n".to_vec());
        let mut output = Vec::new();
        assert!(confirm_in(&mut input, &mut output, true, false).unwrap());
    }

    #[test]
    fn off_terminal_requires_the_flag() {
        let mut input = io::Cursor::new(Vec::new());
        let mut output = Vec::new();
        assert!(matches!(
            confirm_in(&mut input, &mut output, false, false),
            Err(CliError::NeedsYes)
        ));
        assert!(confirm_in(&mut input, &mut output, false, true).unwrap());
    }

    #[test]
    fn preview_escapes_paths_and_totals_actions() {
        let id = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"x");
        let entry = Entry {
            kind: EntryKind::File,
            target: id,
        };
        let plans = vec![
            Plan {
                path: b"add".to_vec(),
                action: Action::Remove,
                before: None,
                after: Some(entry.clone()),
                current: Some(entry.clone()),
                merged: None,
            },
            Plan {
                path: b"bad\nname".to_vec(),
                action: Action::Conflict,
                before: Some(entry.clone()),
                after: Some(entry.clone()),
                current: Some(entry),
                merged: None,
            },
        ];
        let text = render_preview(&plans);
        assert!(text.contains("remove add\n"));
        assert!(text.contains("conflict bad\\x0aname\n"));
        assert!(text.contains("2 paths to undo: 0 revert, 1 remove, 0 restore, 1 conflict\n"));
    }

    #[test]
    fn preview_includes_merge_action_and_count() {
        let id = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"x");
        let entry = Entry {
            kind: EntryKind::File,
            target: id,
        };
        let plans = vec![Plan {
            path: b"auto.txt".to_vec(),
            action: Action::Merge,
            before: Some(entry.clone()),
            after: Some(entry.clone()),
            current: Some(entry),
            merged: Some(b"merged\n".to_vec()),
        }];
        let text = render_preview(&plans);
        assert!(text.contains("merge auto.txt\n"));
        assert!(
            text.contains("1 path to undo: 0 revert, 0 remove, 0 restore, 1 merge, 0 conflict\n")
        );
    }
}
