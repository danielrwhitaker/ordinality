//! `ord undo [--op X] [--force]` (Requirement 12). `ord undo --run` is in
//! [`undo_run`](super::undo_run).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::commands::{prepare, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, IndexedOp, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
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

/// Undoes the latest Operation, or the one `--op` names.
pub fn undo(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return undo_dry_run(args, ctx);
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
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
        let view = load_view(&repo, &before)?;
        let current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
        let current_view = load_view(&repo, &current)?;
        let from = working_copy_tree(&repo, &current_view)?;
        let to = working_copy_tree(&repo, &view)?;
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
/// shared lock and never mutates `.sor/oplog` or checks out files.
fn undo_dry_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::log::open_index(&repo)?;

    let target = match &args.op {
        Some(prefix) => resolve_op(&idx, prefix)?,
        None => idx.undo_target().cloned().ok_or(CliError::NothingToUndo)?,
    };
    let before = target.input_view.clone().ok_or(CliError::NothingToUndo)?;
    let view = load_view(&repo, &before)?;
    let current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
    let current_view = load_view(&repo, &current)?;
    let from = working_copy_tree(&repo, &current_view)?;
    let to = working_copy_tree(&repo, &view)?;

    let from_flat = load_flat(&repo, &from)?;
    let to_flat = load_flat(&repo, &to)?;
    let all_paths: BTreeSet<&[u8]> = from_flat
        .keys()
        .chain(to_flat.keys())
        .map(Vec::as_slice)
        .collect();

    let mut out = String::new();
    let _ = writeln!(
        out,
        "would undo {} ({})",
        id_prefix(&target.op_id),
        super::log::type_name(target.op_type),
    );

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

fn load_flat(repo: &Repo, tree: &ObjectId) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let root = Tree::decode(&repo.store().get(tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(repo.store(), &root, &mut flat, None, EmptyDirs::Keep)?;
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

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    let bytes = repo.store().get(id)?;
    View::decode(&bytes)
        .map_err(KernelError::from)
        .map_err(CliError::from)
}

fn working_copy_tree(repo: &Repo, view: &View) -> Result<ObjectId, CliError> {
    let bytes = repo.store().get(&view.working_copy)?;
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
