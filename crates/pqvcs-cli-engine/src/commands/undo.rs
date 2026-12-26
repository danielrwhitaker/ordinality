//! `ord undo [--op X] [--force]` (Requirement 12). `ord undo --run` is in
//! [`undo_run`](super::undo_run).

use std::fmt::Write as _;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::integrate::after_snapshot;
use super::save::{id_prefix, write_stdout};
use crate::commands::dry_run::{
    compute_wc_diff, render_dry_run_preview, run_dry_run, write_wc_diff_fields,
};
use crate::commands::{prepare, prepare_for_recovery, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::op_resolve::resolve_op;
use crate::ops::{record, IndexedOp, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::term::Style;
use crate::wc::checkout;

/// Stable schema tag for `ord undo --json` payloads.
pub const UNDO_JSON_SCHEMA: &str = "pqvcs/undo/v1";
/// Stable schema tag for `ord redo --json` payloads.
pub const REDO_JSON_SCHEMA: &str = "pqvcs/redo/v1";

/// Arguments of `ord undo`, shared with `ord undo --run`, `ord undo --revision`,
/// and `ord undo --op <OP> --selective`.
#[derive(Debug, Args)]
#[command(
    group(clap::ArgGroup::new("confirmable_undo").args(["selective", "run", "revision"])),
    group(clap::ArgGroup::new("path_scoped_undo").args(["run", "revision"])),
)]
pub struct UndoArgs {
    /// Undo this Operation (an Op_ID prefix) instead of the latest one.
    #[arg(long, conflicts_with_all = ["run", "revision"])]
    pub op: Option<String>,
    /// Undo only the target operation's file changes via 3-way merge, keeping newer operations.
    #[arg(
        long,
        requires = "op",
        conflicts_with_all = ["run", "revision"],
    )]
    pub selective: bool,
    /// Undo one agent run's file changes (a Run_ID prefix).
    #[arg(long, conflicts_with_all = ["op", "revision"])]
    pub run: Option<String>,
    /// Undo a single revision's file changes via 3-way merge, keeping later edits.
    #[arg(
        short = 'r',
        long,
        value_name = "REV",
        conflicts_with_all = ["op", "run"],
    )]
    pub revision: Option<String>,
    /// Parent index (1-based) to reverse against when --revision names a merge revision.
    #[arg(long, value_name = "N", requires = "revision", conflicts_with_all = ["op", "run"])]
    pub parent: Option<usize>,
    /// Apply an undo by agent run, revision, or selective undo without asking.
    #[arg(short = 'y', long, requires = "confirmable_undo")]
    pub yes: bool,
    /// Allow undo during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Show what undo would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Show per-file diffstat for the undo preview.
    #[arg(long, requires = "run", conflicts_with = "op")]
    pub stat: bool,
    /// Show unified patches for the undo preview.
    #[arg(long, requires = "run", conflicts_with = "op")]
    pub patch: bool,
    /// Exclude these file or directory paths when undoing an agent run or revision.
    #[arg(
        long = "exclude",
        value_name = "PATH",
        requires = "path_scoped_undo",
        conflicts_with = "op"
    )]
    pub exclude: Vec<PathBuf>,
    /// Undo only these file or directory paths from the agent run or revision.
    #[arg(
        value_name = "PATH",
        requires = "path_scoped_undo",
        conflicts_with = "op"
    )]
    pub paths: Vec<PathBuf>,
}

/// Resolves the `(op_id_prefix, op_type_name)` label for a redo target by
/// following `target.second_input` to the original undone operation when it
/// exists and is not itself an `op_type::UNDO`. Falls back to `target`
/// otherwise.
pub fn redo_target_label(idx: &OpIndex, target: &IndexedOp) -> (String, String) {
    redo_target_label_with(|id| idx.by_id(id), target)
}

fn redo_target_label_with<'a>(
    lookup: impl Fn(&ObjectId) -> Option<&'a IndexedOp>,
    target: &IndexedOp,
) -> (String, String) {
    if let Some(original) = target
        .second_input
        .as_ref()
        .and_then(lookup)
        .filter(|op| op.op_type != op_type::UNDO)
    {
        return (
            id_prefix(&original.op_id),
            super::log_helpers::type_name(original.op_type),
        );
    }
    (
        id_prefix(&target.op_id),
        super::log_helpers::type_name(target.op_type),
    )
}

/// Refuses to mutate a colocated repository while a Git operation is in
/// progress unless `force` is set.
pub fn refuse_git_in_progress(repo: &Repo, force: bool) -> Result<(), CliError> {
    if force || !crate::git::colocate::is_colocated(repo) {
        return Ok(());
    }
    let dot_git = crate::git::colocate::validate_dot_git(repo.root())?;
    if let Some(operation) = crate::git::index::in_progress(&dot_git)? {
        return Err(CliError::GitInProgress(operation));
    }
    Ok(())
}

/// Emits read-only warnings on stderr when real `commands::prepare` would
/// recover an interrupted checkout/export or import colocated Git ref drift
/// before snapshotting.
pub fn warn_dry_run_preflight(
    repo: &Repo,
    idx: &OpIndex,
    command: &str,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if checkout::marker_path(repo).exists() {
        ctx.write_warning(&format!(
            "an interrupted checkout is pending; real '{command}' will recover it before snapshotting"
        ));
    }
    if crate::git::colocate::is_colocated(repo) {
        if repo
            .dir()
            .join("git")
            .join(crate::git::sync::MARKER)
            .exists()
        {
            ctx.write_warning(&format!(
                "an interrupted Git export is pending; real '{command}' will recover it before snapshotting"
            ));
        }
        if crate::git::import::has_pending_import(repo, idx)? {
            ctx.write_warning(&format!(
                "colocated Git refs have changed since the last sync; real '{command}' will import them before snapshotting"
            ));
        }
    }
    Ok(())
}

/// Which operation `apply_undo_operation` should target.
#[derive(Debug)]
pub enum UndoTargetKind<'a> {
    /// Latest undoable operation (`ord undo`).
    LatestUndo,
    /// Explicit operation prefix (`ord undo --op <prefix>`).
    OpPrefix(&'a str),
    /// Latest active undo operation (`ord redo`).
    Redo,
}

/// Undoes the latest Operation, or the one `--op` names.
pub fn undo(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.revision.is_some() {
        return super::undo_revision::undo_revision(args, ctx);
    }
    if args.selective {
        return super::undo_selective::undo_selective(args, ctx);
    }
    if args.dry_run {
        return undo_dry_run(args, ctx);
    }
    let kind = match args.op.as_deref() {
        Some(prefix) => UndoTargetKind::OpPrefix(prefix),
        None => UndoTargetKind::LatestUndo,
    };
    apply_undo_operation(kind, args.force, ctx.is_json(), ctx)
}

/// Shared execution path for `ord undo`, `ord undo --op`, and `ord redo`.
pub fn apply_undo_operation(
    kind: UndoTargetKind<'_>,
    force: bool,
    as_json: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    let repo = ctx.open_repo(LockMode::Write)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;

    // Every writing command starts with `prepare`; `ord undo` uses recovery
    // preparation so an unexportable pending Git export cannot block recovery.
    let (report, mut bridge) = match kind {
        UndoTargetKind::LatestUndo | UndoTargetKind::OpPrefix(_) => {
            prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?
        }
        UndoTargetKind::Redo => prepare(&repo, &mut idx, &signer, &signer, &[])?,
    };
    for warning in &report.warnings {
        ctx.write_warning(&warning.to_string());
    }

    // `prepare` may have appended a Snapshot; a failure before the undo/redo
    // itself is appended must still name it (Requirement 18.4).
    let (target, view, from, to) = (|| -> Result<_, CliError> {
        let (target, nothing_err) = match kind {
            UndoTargetKind::OpPrefix(prefix) => {
                (resolve_op(&idx, prefix)?, CliError::NothingToUndo)
            }
            UndoTargetKind::LatestUndo => (
                idx.undo_target().cloned().ok_or(CliError::NothingToUndo)?,
                CliError::NothingToUndo,
            ),
            UndoTargetKind::Redo => (
                idx.redo_target().cloned().ok_or(CliError::NothingToRedo)?,
                CliError::NothingToRedo,
            ),
        };
        let before = target.input_view.clone().ok_or(nothing_err)?;
        let view = load_view(repo.store(), &before)?;
        let current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
        let current_view = load_view(repo.store(), &current)?;
        let from = working_copy_tree(&repo, repo.store(), &current_view)?;
        let to = working_copy_tree(&repo, repo.store(), &view)?;
        checkout::begin(&repo, &from, &to)?;
        Ok((target, view, from, to))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let (action, display_id, display_type) = match kind {
        UndoTargetKind::LatestUndo | UndoTargetKind::OpPrefix(_) => (
            "undid",
            id_prefix(&target.op_id),
            super::log_helpers::type_name(target.op_type),
        ),
        UndoTargetKind::Redo => {
            let (id, op_type_name) = redo_target_label(&idx, &target);
            ("redid", id, op_type_name)
        }
    };

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::UNDO,
        &view,
        &[],
        Some(&target.op_id),
    )?;
    let is_redo = matches!(kind, UndoTargetKind::Redo);
    let (checkout_report, wc_state) =
        checkout::checkout_with_state(&repo, &mut idx, &signer, &from, &to, bridge.take_wc_state())
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
    bridge.set_wc_state(wc_state);
    reconcile_head_after_undo(&repo, &view, &target.op_id, &op).map_err(|source| {
        CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        }
    })?;

    if as_json {
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| {
                let (cmd, schema) = if is_redo {
                    ("redo", REDO_JSON_SCHEMA)
                } else {
                    ("undo", UNDO_JSON_SCHEMA)
                };
                let wc_rev = repo.workspace_working_copy(&view)?;
                let out = json::success_stream(cmd, 384, |w| {
                    w.object(|obj| {
                        obj.field_str("schema", schema);
                        if !is_redo {
                            obj.field_str("mode", "op");
                        }
                        obj.field_bool("dry_run", false);
                        obj.field_str("op_id", &op.render());
                        obj.field_str("target_op_id", &target.op_id.render());
                        obj.field_str(
                            "target_op_type",
                            &super::log_helpers::type_name(target.op_type),
                        );
                        obj.field_str("working_copy", &wc_rev.render());
                        obj.field_object("checkout", |co| {
                            co.field_u64("written", checkout_report.written.len() as u64);
                            co.field_u64("removed", checkout_report.removed.len() as u64);
                            co.field_u64("rescued", checkout_report.rescued.len() as u64);
                            co.field_u64(
                                "unmaterialized",
                                checkout_report.unmaterialized.len() as u64,
                            );
                            co.field_u64("pending", checkout_report.pending.len() as u64);
                        });
                    });
                });
                write_stdout(ctx, &out)
            })
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })
    } else {
        let text = render_undo_done(
            action,
            &display_id,
            &display_type,
            &checkout_report,
            ctx.presentation().style(),
        );
        ctx.print_human(&text)
            .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })
    }
}

fn reconcile_head_after_undo(
    repo: &Repo,
    restored_view: &View,
    undone_op: &ObjectId,
    undo_op: &ObjectId,
) -> Result<(), CliError> {
    let current = crate::head::read(repo)?;
    let recorded_before = pqvcs_cli_core::head::lookup_before(repo, undone_op)?;
    if current.is_none() && recorded_before.is_none() {
        return Ok(());
    }
    let wc = Change::decode(&repo.store().get(&restored_view.working_copy)?)
        .map_err(KernelError::from)?;
    let wc_parent = wc.parents.first();
    let (candidate, from_history) = match recorded_before {
        Some(before) => (before, true),
        None => (current.clone(), false),
    };
    if let Some(desired) = pqvcs_cli_core::head::reconcile_for_view(
        restored_view,
        wc_parent,
        candidate.as_ref(),
        from_history,
    ) && current.as_ref() != Some(&desired)
    {
        crate::head::write_transition(repo, undo_op, current, &desired)?;
    }
    Ok(())
}

/// Appends recovery and working-copy notices from a [`checkout::CheckoutReport`]
/// (`rescues`, `unmaterialized`, `pending`, and `left`) to `out`, escaping all
/// paths before applying `style`.
pub(crate) fn write_checkout_notices(
    out: &mut String,
    report: &checkout::CheckoutReport,
    style: Style,
) {
    for rescue in &report.rescues {
        let change: String = rescue.change.render().chars().take(8).collect();
        let _ = writeln!(
            out,
            "{} {} files into {}",
            style.warning("rescued"),
            rescue.paths.len(),
            style.change_id_unique(&change),
        );
    }
    for path in &report.unmaterialized {
        let escaped = escape(path);
        let _ = writeln!(out, "{} {escaped}", style.warning("unmaterialized"));
    }
    for path in &report.pending {
        let escaped = escape(path);
        let _ = writeln!(out, "{} {escaped}", style.warning("pending"));
    }
    for path in &report.left {
        let escaped = escape(path);
        let _ = writeln!(out, "{} {escaped}", style.warning("left"));
    }
}

/// Renders the completion summary and checkout notices for live `ord undo` and
/// `ord redo`.
fn render_undo_done(
    action: &str,
    target_id: &str,
    target_type: &str,
    report: &checkout::CheckoutReport,
    style: Style,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} {}",
        style.ok(action),
        style.revision_id_unique(target_id),
        style.dim(&format!("({target_type})")),
    );
    let written = report.written.len();
    let removed = report.removed.len();
    let total = written.saturating_add(removed);
    if total == 0 {
        let _ = writeln!(out, "{}", style.dim("no working-copy path changes"));
    } else {
        let _ = writeln!(
            out,
            "{total} {} changed: {written} written, {removed} removed",
            if total == 1 { "path" } else { "paths" },
        );
    }
    write_checkout_notices(&mut out, report, style);
    out
}

/// Read-only preview of `ord undo [--op <prefix>] --dry-run`. Opens under the
/// shared lock and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`,
/// or the working copy.
fn undo_dry_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord undo", |state| {
        let (header, target_op, target_op_type, from_view, to_view) =
            match (&args.op, state.simulated_view.clone()) {
                (None, Some(sim_view)) => {
                    let recorded_current = state
                        .idx
                        .current_view()
                        .cloned()
                        .ok_or(CliError::NothingToUndo)?;
                    let to_view = load_view(state.overlay, &recorded_current)?;
                    (
                        "would undo unsaved working-copy changes (snapshot)".to_owned(),
                        None,
                        "snapshot".to_owned(),
                        sim_view,
                        to_view,
                    )
                }
                (Some(prefix), sim_view) => {
                    let target = resolve_op(state.idx, prefix)?;
                    let before = target.input_view.clone().ok_or(CliError::NothingToUndo)?;
                    let to_view = load_view(state.overlay, &before)?;
                    let from_view = match sim_view {
                        Some(view) => view,
                        None => {
                            let current = state
                                .idx
                                .current_view()
                                .cloned()
                                .ok_or(CliError::NothingToUndo)?;
                            load_view(state.overlay, &current)?
                        }
                    };
                    let op_type_str = super::log_helpers::type_name(target.op_type);
                    (
                        format!("would undo {} ({})", id_prefix(&target.op_id), op_type_str,),
                        Some(target.op_id),
                        op_type_str,
                        from_view,
                        to_view,
                    )
                }
                (None, None) => {
                    let target = state
                        .idx
                        .undo_target()
                        .cloned()
                        .ok_or(CliError::NothingToUndo)?;
                    let before = target.input_view.clone().ok_or(CliError::NothingToUndo)?;
                    let to_view = load_view(state.overlay, &before)?;
                    let current = state
                        .idx
                        .current_view()
                        .cloned()
                        .ok_or(CliError::NothingToUndo)?;
                    let from_view = load_view(state.overlay, &current)?;
                    let op_type_str = super::log_helpers::type_name(target.op_type);
                    (
                        format!("would undo {} ({})", id_prefix(&target.op_id), op_type_str,),
                        Some(target.op_id),
                        op_type_str,
                        from_view,
                        to_view,
                    )
                }
            };

        let from = working_copy_tree(state.repo, state.overlay, &from_view)?;
        let to = working_copy_tree(state.repo, state.overlay, &to_view)?;
        if ctx.is_json() {
            let wc_diff = compute_wc_diff(state.overlay, &from, &to)?;
            let out = json::success_stream("undo", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", UNDO_JSON_SCHEMA);
                    obj.field_str("mode", "op");
                    obj.field_bool("dry_run", true);
                    match &target_op {
                        Some(id) => obj.field_str("target_op_id", &id.render()),
                        None => obj.field_null("target_op_id"),
                    }
                    obj.field_str("target_op_type", &target_op_type);
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }
        let out = render_dry_run_preview(
            state.overlay,
            &header,
            &from,
            &to,
            ctx.presentation().style(),
        )?;
        ctx.print_human(&out)
    })
}

/// Returns the tree object ID of the active workspace's working-copy change referenced by `view`.
pub fn working_copy_tree(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
) -> Result<ObjectId, CliError> {
    let wc = repo.workspace_working_copy(view)?;
    let bytes = store.get(wc)?;
    let change = Change::decode(&bytes).map_err(KernelError::from)?;
    Ok(change.tree)
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::*;

    #[test]
    fn failure_after_a_snapshot_names_it() {
        let snapshot = ObjectId::of_encoded(HashAlgorithm::Sha384, b"snapshot");
        let error = after_snapshot(Some(&snapshot), CliError::NothingToUndo);
        match error {
            CliError::RecordedThenFailed { op, source } => {
                assert_eq!(op, id_prefix(&snapshot));
                assert!(matches!(*source, CliError::NothingToUndo));
            }
            other => panic!("expected RecordedThenFailed, got {other:?}"),
        }
    }

    #[test]
    fn failure_without_a_snapshot_is_unchanged() {
        let error = after_snapshot(None, CliError::NothingToUndo);
        assert!(matches!(error, CliError::NothingToUndo));
    }

    #[test]
    fn undo_dry_run_skips_untouched_sibling_directories() {
        use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
        use pqvcs_kernel::store::MemoryStore;

        struct CountingStore<'a> {
            inner: &'a dyn ObjectStore,
            gets: std::cell::RefCell<Vec<ObjectId>>,
        }

        impl ObjectStore for CountingStore<'_> {
            fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
                self.inner.put(encoded)
            }

            fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
                self.gets.borrow_mut().push(id.clone());
                self.inner.get(id)
            }

            fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
                self.inner.contains(id)
            }
        }

        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let blob = |s: &[u8]| {
            let obj = pqvcs_kernel::object::Blob {
                content: s.to_vec(),
            };
            store.put(&obj.encode().unwrap()).unwrap()
        };
        let put_tree = |entries: Vec<TreeEntry>| {
            store
                .put(&Tree::new(entries).unwrap().encode().unwrap())
                .unwrap()
        };

        let untouched = put_tree(vec![TreeEntry {
            name: b"keep.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"keep"),
        }]);
        let touched_from = put_tree(vec![
            TreeEntry {
                name: b"edit.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v2"),
            },
            TreeEntry {
                name: b"added.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"added"),
            },
        ]);
        let touched_to = put_tree(vec![
            TreeEntry {
                name: b"edit.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v1"),
            },
            TreeEntry {
                name: b"removed.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"removed"),
            },
        ]);
        let from_root = put_tree(vec![
            TreeEntry {
                name: b"touched".to_vec(),
                kind: EntryKind::Directory,
                target: touched_from,
            },
            TreeEntry {
                name: b"untouched".to_vec(),
                kind: EntryKind::Directory,
                target: untouched.clone(),
            },
        ]);
        let to_root = put_tree(vec![
            TreeEntry {
                name: b"touched".to_vec(),
                kind: EntryKind::Directory,
                target: touched_to,
            },
            TreeEntry {
                name: b"untouched".to_vec(),
                kind: EntryKind::Directory,
                target: untouched.clone(),
            },
        ]);

        let counting = CountingStore {
            inner: &store,
            gets: std::cell::RefCell::new(Vec::new()),
        };
        let rendered = render_dry_run_preview(
            &counting,
            "would undo test",
            &from_root,
            &to_root,
            Style::plain(),
        )
        .unwrap();
        assert_eq!(
            rendered,
            "would undo test\n\
             remove touched/added.txt\n\
             revert touched/edit.txt\n\
             restore touched/removed.txt\n\
             3 paths to change: 1 revert, 1 remove, 1 restore\n"
        );
        assert!(
            !counting.gets.borrow().contains(&untouched),
            "untouched sibling directory must not be decoded during undo --dry-run"
        );

        let colored = render_dry_run_preview(
            &store,
            "would undo test",
            &from_root,
            &to_root,
            Style::colored(),
        )
        .unwrap();
        assert!(
            colored.contains("\x1b["),
            "expected ANSI escapes: {colored}"
        );
        assert_eq!(strip_ansi(&colored), rendered);
    }

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for ch in chars.by_ref() {
                    if ch == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn render_undo_done_formats_counts_and_all_checkout_notices() {
        use pqvcs_kernel::history::ChangeId;

        let rescue_op = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rescue-op");
        let rescue_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rescue-rev");
        let rescue_change = ChangeId([0xab; 16]);
        let rescue_prefix: String = rescue_change.render().chars().take(8).collect();

        let report = checkout::CheckoutReport {
            rescued: vec![rescue_rev.clone()],
            rescues: vec![checkout::Rescue {
                op: rescue_op,
                revision: rescue_rev,
                change: rescue_change,
                paths: vec![b"dirty.txt".to_vec(), b"other.txt".to_vec()],
            }],
            unmaterialized: vec![b"bad\npath.txt".to_vec()],
            pending: vec![b"locked.txt".to_vec()],
            written: vec![b"a.txt".to_vec(), b"b.txt".to_vec()],
            removed: vec![b"c.txt".to_vec()],
            left: vec![b"left\x1bfile.txt".to_vec()],
        };

        let plain = render_undo_done(
            "undid",
            "sha384:0123456789ab",
            "snapshot",
            &report,
            Style::plain(),
        );
        assert_eq!(
            plain,
            format!(
                "undid sha384:0123456789ab (snapshot)\n\
                 3 paths changed: 2 written, 1 removed\n\
                 rescued 2 files into {rescue_prefix}\n\
                 unmaterialized bad\\x0apath.txt\n\
                 pending locked.txt\n\
                 left left\\x1bfile.txt\n"
            )
        );
        assert!(!plain.contains('\x1b'), "plain output must have no ANSI");

        let colored = render_undo_done(
            "undid",
            "sha384:0123456789ab",
            "snapshot",
            &report,
            Style::colored(),
        );
        assert!(
            colored.contains("\x1b["),
            "expected ANSI escapes: {colored}"
        );
        assert_eq!(strip_ansi(&colored), plain);
    }

    #[test]
    fn render_undo_done_handles_zero_changes_and_redo_action() {
        let report = checkout::CheckoutReport::default();
        let plain = render_undo_done(
            "redid",
            "sha384:fedcba987654",
            "save",
            &report,
            Style::plain(),
        );
        assert_eq!(
            plain,
            "redid sha384:fedcba987654 (save)\nno working-copy path changes\n"
        );
        let colored = render_undo_done(
            "redid",
            "sha384:fedcba987654",
            "save",
            &report,
            Style::colored(),
        );
        assert!(colored.contains("\x1b["));
        assert_eq!(strip_ansi(&colored), plain);
    }

    #[test]
    fn redo_target_label_resolves_original_and_falls_back_cleanly() {
        use std::collections::HashMap;

        use pqvcs_kernel::crypto::KeyId;

        use super::redo_target_label_with;
        use crate::ops::IndexedOp;

        let make_op =
            |position: usize, tag: &[u8], op_type: u64, second_input: Option<ObjectId>| IndexedOp {
                position,
                op_id: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
                signer: KeyId([0u8; 48]),
                op_type,
                run: None,
                input_view: Some(ObjectId::of_encoded(HashAlgorithm::Sha384, b"in")),
                second_input,
                output_view: ObjectId::of_encoded(HashAlgorithm::Sha384, b"out"),
                created: Vec::new(),
                client_time: 0,
                undone: false,
            };

        let save_op = make_op(1, b"save-op", op_type::SAVE, None);
        let undo_of_save = make_op(2, b"undo-save", op_type::UNDO, Some(save_op.op_id.clone()));
        let undo_without_second = make_op(3, b"undo-none", op_type::UNDO, None);
        let undo_unknown = make_op(
            4,
            b"undo-unknown",
            op_type::UNDO,
            Some(ObjectId::of_encoded(HashAlgorithm::Sha384, b"missing")),
        );
        let nested_undo = make_op(
            5,
            b"nested-undo",
            op_type::UNDO,
            Some(undo_of_save.op_id.clone()),
        );

        let ops: HashMap<ObjectId, &IndexedOp> = [
            (save_op.op_id.clone(), &save_op),
            (undo_of_save.op_id.clone(), &undo_of_save),
            (undo_without_second.op_id.clone(), &undo_without_second),
            (undo_unknown.op_id.clone(), &undo_unknown),
            (nested_undo.op_id.clone(), &nested_undo),
        ]
        .into_iter()
        .collect();
        let lookup = |id: &ObjectId| ops.get(id).copied();

        assert_eq!(
            redo_target_label_with(lookup, &undo_of_save),
            (id_prefix(&save_op.op_id), "save".to_owned())
        );
        assert_eq!(
            redo_target_label_with(lookup, &undo_without_second),
            (id_prefix(&undo_without_second.op_id), "undo".to_owned())
        );
        assert_eq!(
            redo_target_label_with(lookup, &undo_unknown),
            (id_prefix(&undo_unknown.op_id), "undo".to_owned())
        );
        assert_eq!(
            redo_target_label_with(lookup, &nested_undo),
            (id_prefix(&nested_undo.op_id), "undo".to_owned())
        );
    }
}
