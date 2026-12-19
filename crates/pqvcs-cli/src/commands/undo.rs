//! `ord undo [--op X] [--force]` (Requirement 12). `ord undo --run` is in
//! [`undo_run`](super::undo_run).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::commands::prepare;
use crate::display::escape;
use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, IndexedOp, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::state::Entry;
use crate::wc::tree::{flatten, EmptyDirs};

/// Arguments of `ord undo`, shared with `ord undo --run`.
#[derive(Debug, Args)]
pub struct UndoArgs {
    /// Undo this Operation (an Op_ID prefix) instead of the latest one.
    #[arg(long, conflicts_with = "run")]
    pub op: Option<String>,
    /// Undo one agent run's file changes (a Run_ID prefix).
    #[arg(long)]
    pub run: Option<String>,
    /// Apply an undo by agent run without asking.
    #[arg(long, requires = "run")]
    pub yes: bool,
    /// Allow undo during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,
    /// Show what undo would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

pub(crate) fn refuse_git_in_progress(repo: &Repo, force: bool) -> Result<(), CliError> {
    if force || !crate::git::colocate::is_colocated(repo) {
        return Ok(());
    }
    if let Some(operation) = crate::git::index::in_progress(&repo.root().join(".git"))? {
        return Err(CliError::GitInProgress(operation));
    }
    Ok(())
}

/// Emits read-only warnings on stderr when real `commands::prepare` would
/// recover an interrupted checkout/export or import colocated Git ref drift
/// before snapshotting.
pub(crate) fn warn_dry_run_preflight(repo: &Repo, idx: &OpIndex) -> Result<(), CliError> {
    if checkout::marker_path(repo).exists() {
        eprintln!(
            "ord: warning: an interrupted checkout is pending; real 'ord undo' will recover it before snapshotting"
        );
    }
    if crate::git::colocate::is_colocated(repo) {
        if repo
            .dir()
            .join("git")
            .join(crate::git::sync::MARKER)
            .exists()
        {
            eprintln!(
                "ord: warning: an interrupted Git export is pending; real 'ord undo' will recover it before snapshotting"
            );
        }
        if crate::git::import::has_pending_import(repo, idx)? {
            eprintln!(
                "ord: warning: colocated Git refs have changed since the last sync; real 'ord undo' will import them before snapshotting"
            );
        }
    }
    Ok(())
}

/// Undoes the latest Operation, or the one `--op` names.
pub fn undo(args: &UndoArgs) -> Result<(), CliError> {
    if args.dry_run {
        return undo_dry_run(args);
    }
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;

    // Every writing command starts with `prepare`.
    let report = prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    for warning in &report.warnings {
        eprintln!("ord: warning: {warning}");
    }

    // `prepare` may have appended a Snapshot; a failure before the undo
    // itself is appended must still name it (Requirement 18.4).
    let (target, view, from, to) = (|| -> Result<_, CliError> {
        let target = match &args.op {
            Some(prefix) => resolve_op(&idx, prefix)?,
            None => idx.undo_target().cloned().ok_or(CliError::NothingToUndo)?,
        };
        let before = target.input_view.clone().ok_or(CliError::NothingToUndo)?;
        let view = load_view(repo.store(), &before)?;
        let current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
        let current_view = load_view(repo.store(), &current)?;
        let from = working_copy_tree(repo.store(), &current_view)?;
        let to = working_copy_tree(repo.store(), &view)?;
        checkout::begin(&repo, &from, &to)?;
        Ok((target, view, from, to))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::UNDO,
        &view,
        &[],
        Some(&target.op_id),
    )?;
    checkout::checkout(&repo, &mut idx, &signer, &from, &to)
        .and_then(|_| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord undo [--op <prefix>] --dry-run`. Opens under the
/// shared lock and never mutates `.sor/oplog`, `.sor/objects`, `.sor/wc-state`,
/// or the working copy.
fn undo_dry_run(args: &UndoArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Read)?;
    refuse_git_in_progress(&repo, args.force)?;
    let idx = super::log::open_index(&repo)?;
    warn_dry_run_preflight(&repo, &idx)?;

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let simulated_view = if idx.current_view().is_some() {
        let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
        for warning in &scan.report.warnings {
            eprintln!("ord: warning: {warning}");
        }
        scan.changed.map(|(view, _)| view)
    } else {
        None
    };

    let (header, from_view, to_view) = match (&args.op, simulated_view) {
        (None, Some(sim_view)) => {
            let recorded_current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
            let to_view = load_view(&overlay, &recorded_current)?;
            (
                "would undo unsaved working-copy changes (snapshot)".to_owned(),
                sim_view,
                to_view,
            )
        }
        (Some(prefix), sim_view) => {
            let target = resolve_op(&idx, prefix)?;
            let before = target.input_view.clone().ok_or(CliError::NothingToUndo)?;
            let to_view = load_view(&overlay, &before)?;
            let from_view = match sim_view {
                Some(view) => view,
                None => {
                    let current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
                    load_view(&overlay, &current)?
                }
            };
            (
                format!(
                    "would undo {} ({})",
                    id_prefix(&target.op_id),
                    super::log::type_name(target.op_type),
                ),
                from_view,
                to_view,
            )
        }
        (None, None) => {
            let target = idx.undo_target().cloned().ok_or(CliError::NothingToUndo)?;
            let before = target.input_view.clone().ok_or(CliError::NothingToUndo)?;
            let to_view = load_view(&overlay, &before)?;
            let current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
            let from_view = load_view(&overlay, &current)?;
            (
                format!(
                    "would undo {} ({})",
                    id_prefix(&target.op_id),
                    super::log::type_name(target.op_type),
                ),
                from_view,
                to_view,
            )
        }
    };

    let from = working_copy_tree(&overlay, &from_view)?;
    let to = working_copy_tree(&overlay, &to_view)?;

    let from_flat = load_flat(&overlay, &from)?;
    let to_flat = load_flat(&overlay, &to)?;
    let all_paths: BTreeSet<&[u8]> = from_flat
        .keys()
        .chain(to_flat.keys())
        .map(Vec::as_slice)
        .collect();

    let mut out = String::new();
    let _ = writeln!(out, "{header}");

    let mut reverts = 0usize;
    let mut removes = 0usize;
    let mut restores = 0usize;
    for path in all_paths {
        match (from_flat.get(path), to_flat.get(path)) {
            (Some(cur), Some(tgt)) if cur == tgt => continue,
            (Some(_), Some(_)) => {
                reverts = reverts.saturating_add(1);
                let _ = writeln!(out, "revert {}", escape(path));
            }
            (Some(_), None) => {
                removes = removes.saturating_add(1);
                let _ = writeln!(out, "remove {}", escape(path));
            }
            (None, Some(_)) => {
                restores = restores.saturating_add(1);
                let _ = writeln!(out, "restore {}", escape(path));
            }
            (None, None) => continue,
        }
    }

    let total = reverts.saturating_add(removes).saturating_add(restores);
    if total == 0 {
        let _ = writeln!(out, "no working-copy path changes");
    } else {
        let _ = writeln!(
            out,
            "{total} {} to change: {reverts} revert, {removes} remove, {restores} restore",
            if total == 1 { "path" } else { "paths" },
        );
    }
    super::log::print(&out)
}

fn load_flat(
    store: &dyn ObjectStore,
    tree: &ObjectId,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let root = Tree::decode(&store.get(tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(store, &root, &mut flat, None, EmptyDirs::Keep)?;
    Ok(flat)
}

/// The Operation named by an Op_ID digest prefix: lowercase hex, at least six
/// digits, optionally after the Repository's hash name and a colon.
fn resolve_op(idx: &OpIndex, prefix: &str) -> Result<IndexedOp, CliError> {
    let unknown = || CliError::Kernel(KernelError::InvalidParams("unknown operation"));
    let digits = match prefix.split_once(':') {
        Some((name, digits)) => {
            let matches = idx
                .ops()
                .first()
                .is_some_and(|op| op.op_id.alg().name() == name);
            if !matches {
                return Err(unknown());
            }
            digits
        }
        None => prefix,
    };
    let hex_digits = digits
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if digits.len() < 6 || !hex_digits {
        return Err(unknown());
    }
    let matches: Vec<&IndexedOp> = idx
        .ops()
        .iter()
        .filter(|op| hex::encode(op.op_id.digest()).starts_with(digits))
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(unknown()),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous operation",
        ))),
    }
}

fn load_view(store: &dyn ObjectStore, id: &ObjectId) -> Result<View, CliError> {
    let bytes = store.get(id)?;
    View::decode(&bytes)
        .map_err(KernelError::from)
        .map_err(CliError::from)
}

fn working_copy_tree(store: &dyn ObjectStore, view: &View) -> Result<ObjectId, CliError> {
    let bytes = store.get(&view.working_copy)?;
    let change = Change::decode(&bytes).map_err(KernelError::from)?;
    Ok(change.tree)
}

/// The short form errors print for an Operation ID.
fn id_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

/// An error from before the undo was appended, naming the Snapshot `prepare`
/// recorded, if any (Requirement 18.4).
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
}
