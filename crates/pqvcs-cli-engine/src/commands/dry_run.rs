//! Shared read-only `--dry-run` context and working-copy path diff rendering.
//!
//! Opens the repository under [`LockMode::Read`], checks active Git
//! operations, emits preflight warnings, scans any unsaved working-copy edits
//! into an ephemeral [`ScanOverlayStore`] without ever persisting objects, and
//! renders working-copy path diffs with [`TreeCache::diff_trees`].

use std::fmt::Write as _;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::save_helpers::print_snapshot_warnings;
use crate::commands::undo_helpers::{refuse_git_in_progress, warn_dry_run_preflight};
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::term::Style;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::tree::TreeCache;

/// Read-only state for a single `--dry-run` invocation.
#[derive(Debug)]
pub struct DryRunState<'a> {
    /// Repository opened under [`LockMode::Read`].
    pub repo: &'a Repo,
    /// Read-only operation index.
    pub idx: &'a OpIndex,
    /// Ephemeral object store holding any simulated scan or rewrite objects.
    pub overlay: &'a ScanOverlayStore<'a>,
    /// Simulated working-copy [`View`] if unsaved working-copy edits exist.
    pub simulated_view: Option<View>,
}

impl DryRunState<'_> {
    /// Returns the effective current [`View`]: the simulated working-copy view
    /// if unsaved edits were scanned, or the latest recorded view from the log.
    pub fn effective_view(&self) -> Result<View, CliError> {
        if let Some(view) = &self.simulated_view {
            return Ok(view.clone());
        }
        let view_id = self.idx.current_view().ok_or(KernelError::InvalidParams(
            "command needs the init operation first",
        ))?;
        let bytes = self.overlay.get(view_id)?;
        Ok(View::decode(&bytes).map_err(KernelError::from)?)
    }
}

/// Opens a repository under [`LockMode::Read`], checks Git-in-progress and
/// preflight warnings for `command`, scans unsaved working-copy edits into a
/// [`ScanOverlayStore`] without persisting them, and invokes `f`.
pub fn run_dry_run<T>(
    ctx: &RunContext,
    force: bool,
    command: &str,
    f: impl FnOnce(&DryRunState<'_>) -> Result<T, CliError>,
) -> Result<T, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    refuse_git_in_progress(&repo, force)?;
    let idx = super::open_index_read_only(&repo)?;
    if !ctx.is_json() {
        warn_dry_run_preflight(&repo, &idx, command, ctx)?;
    }

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let simulated_view = if idx.current_view().is_some() {
        let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
        if !ctx.is_json() {
            print_snapshot_warnings(ctx, &scan.report);
        }
        scan.changed.map(|(view, _)| view)
    } else {
        None
    };

    let state = DryRunState {
        repo: &repo,
        idx: &idx,
        overlay: &overlay,
        simulated_view,
    };
    f(&state)
}

/// Renders working-copy path changes between `from` and `to` trees using
/// [`TreeCache::diff_trees`], including the summary line.
pub fn render_wc_diff(
    store: &dyn ObjectStore,
    from: &ObjectId,
    to: &ObjectId,
    style: Style,
) -> Result<String, CliError> {
    let mut cache = TreeCache::new(store);
    let diff = cache.diff_trees(from, to)?;

    let mut out = String::new();
    let mut reverts = 0usize;
    let mut removes = 0usize;
    let mut restores = 0usize;
    for (path, change) in &diff {
        match (&change.old, &change.new) {
            (Some(_), Some(_)) => {
                reverts = reverts.saturating_add(1);
                let escaped = escape(path);
                let _ = writeln!(out, "{} {escaped}", style.modified("revert"));
            }
            (Some(_), None) => {
                removes = removes.saturating_add(1);
                let escaped = escape(path);
                let _ = writeln!(out, "{} {escaped}", style.deleted("remove"));
            }
            (None, Some(_)) => {
                restores = restores.saturating_add(1);
                let escaped = escape(path);
                let _ = writeln!(out, "{} {escaped}", style.added("restore"));
            }
            (None, None) => continue,
        }
    }

    let total = reverts.saturating_add(removes).saturating_add(restores);
    if total == 0 {
        let _ = writeln!(out, "{}", style.dim("no working-copy path changes"));
    } else {
        let _ = writeln!(
            out,
            "{total} {} to change: {reverts} revert, {removes} remove, {restores} restore",
            if total == 1 { "path" } else { "paths" },
        );
    }
    Ok(out)
}

/// Renders a header line followed by the working-copy path diff between `from`
/// and `to`.
pub fn render_dry_run_preview(
    store: &dyn ObjectStore,
    header: &str,
    from: &ObjectId,
    to: &ObjectId,
    style: Style,
) -> Result<String, CliError> {
    let mut out = String::new();
    let _ = writeln!(out, "{}", style.header(header));
    out.push_str(&render_wc_diff(store, from, to, style)?);
    Ok(out)
}

/// Structured working-copy path diff for `--dry-run --json` payloads.
#[derive(Debug)]
pub struct DryRunWcDiff {
    pub(crate) changes: Vec<(&'static str, Vec<u8>)>,
    pub(crate) revert: usize,
    pub(crate) remove: usize,
    pub(crate) restore: usize,
}

/// Computes the working-copy path diff between `from` and `to`.
pub fn compute_wc_diff(
    store: &dyn ObjectStore,
    from: &ObjectId,
    to: &ObjectId,
) -> Result<DryRunWcDiff, CliError> {
    let mut cache = TreeCache::new(store);
    let diff = cache.diff_trees(from, to)?;
    let mut changes = Vec::new();
    let mut revert = 0usize;
    let mut remove = 0usize;
    let mut restore = 0usize;
    for (path, change) in diff {
        match (&change.old, &change.new) {
            (Some(_), Some(_)) => {
                revert = revert.saturating_add(1);
                changes.push(("revert", path));
            }
            (Some(_), None) => {
                remove = remove.saturating_add(1);
                changes.push(("remove", path));
            }
            (None, Some(_)) => {
                restore = restore.saturating_add(1);
                changes.push(("restore", path));
            }
            (None, None) => {}
        }
    }
    Ok(DryRunWcDiff {
        changes,
        revert,
        remove,
        restore,
    })
}

/// Writes `working_copy_changes` and `working_copy_summary` fields into a JSON object.
pub fn write_wc_diff_fields(obj: &mut crate::json::JsonObject<'_>, diff: &DryRunWcDiff) {
    obj.field_array("working_copy_changes", |arr| {
        for (action, path) in &diff.changes {
            arr.object(|item| {
                item.field_str("action", action);
                item.field_str("path", &String::from_utf8_lossy(path));
            });
        }
    });
    obj.field_object("working_copy_summary", |sum| {
        sum.field_u64("total", diff.changes.len() as u64);
        sum.field_u64("revert", diff.revert as u64);
        sum.field_u64("remove", diff.remove as u64);
        sum.field_u64("restore", diff.restore as u64);
    });
}
