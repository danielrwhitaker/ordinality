//! Snapshot facade wiring [`pqvcs_cli_wc::wc::scan`] with colocated
//! [`pqvcs_cli_bridge_api::git_wc_rules`].

use pqvcs_cli_bridge_api::{git_wc_rules, git_wc_rules_read_only, BridgeContext};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

#[cfg(any(test, debug_assertions))]
pub use pqvcs_cli_wc::wc::scan::{file_open_count, reset_file_open_count};
pub use pqvcs_cli_wc::wc::scan::{
    record_scan, record_scan_returning_state, scan_revision_with_rules,
    scan_revision_with_store_and_rules, snapshot_with_rules, snapshot_with_rules_and_options,
    verify_wc_matches_state, RevisionScan, SnapshotReport, Warning,
};

/// Reads the working copy and records a snapshot Operation if it changed
/// (design.md, "CLI: snapshot"). Returns the Op_ID, or `None` when nothing
/// changed. Warnings go to standard error.
pub fn snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<Option<ObjectId>, CliError> {
    let report = snapshot_with(repo, idx, signer, &[])?;
    for w in &report.warnings {
        crate::helpers::write_warning(&w.to_string());
    }
    Ok(report.op)
}

/// [`snapshot`], adding the untracked paths in `include` (and below them)
/// whatever their size (`ord save --include`, Requirement 8.11), and
/// returning the warnings and too-large files instead of printing them.
pub fn snapshot_with(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let rules = git_wc_rules(repo, None)?;
    let (report, _) = snapshot_with_rules(repo, idx, signer, include, &[], rules, None)?;
    Ok(report)
}

/// Same as [`snapshot_with`], reusing cached Git config/state from `ctx` and
/// storing the saved [`WcState`](pqvcs_cli_core::wc::state::WcState) and
/// [`SnapshotTreeState`](pqvcs_cli_core::wc::tree::SnapshotTreeState) into `ctx`
/// for downstream reuse in the same command.
pub fn snapshot_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
    ctx: &mut BridgeContext,
) -> Result<SnapshotReport, CliError> {
    snapshot_with_context_options(repo, idx, signer, include, ctx, true)
}

/// Same as [`snapshot_with_context`], with explicit control over whether Step 6
/// runs `portability_warnings` (skipped by `ord status`, which runs
/// `portability_warnings` once over the full tree in `collect_status`).
pub(crate) fn snapshot_with_context_options(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
    ctx: &mut BridgeContext,
    check_portability: bool,
) -> Result<SnapshotReport, CliError> {
    let cached_wc_state = ctx.take_wc_state();
    let rules = git_wc_rules(repo, Some(ctx))?;
    let (report, state, snapshot_tree) = snapshot_with_rules_and_options(
        repo,
        idx,
        signer,
        include,
        &[],
        rules,
        cached_wc_state,
        check_portability,
    )?;
    ctx.set_wc_state(state);
    if let Some(tree) = snapshot_tree {
        ctx.set_snapshot_tree(tree);
    }
    Ok(report)
}

/// [`snapshot_with`] that preserves the existing `EntryKind::Conflict` entries
/// and `WC_State` records for `preserve_conflicts` instead of auto-resolving
/// them if edited on disk.
pub fn snapshot_preserving_conflicts(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    preserve_conflicts: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let rules = git_wc_rules(repo, None)?;
    let (report, _) = snapshot_with_rules(repo, idx, signer, &[], preserve_conflicts, rules, None)?;
    Ok(report)
}

/// Same as [`snapshot_preserving_conflicts`], reusing cached Git config/state
/// and [`WcState`](pqvcs_cli_core::wc::state::WcState) from `ctx` and storing
/// the updated `WcState` back into `ctx`.
pub fn snapshot_preserving_conflicts_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    preserve_conflicts: &[Vec<u8>],
    ctx: &mut BridgeContext,
) -> Result<SnapshotReport, CliError> {
    let cached_wc_state = ctx.take_wc_state();
    let rules = git_wc_rules(repo, Some(ctx))?;
    let (report, state, snapshot_tree) = snapshot_with_rules_and_options(
        repo,
        idx,
        signer,
        &[],
        preserve_conflicts,
        rules,
        cached_wc_state,
        true,
    )?;
    ctx.set_wc_state(state);
    if let Some(tree) = snapshot_tree {
        ctx.set_snapshot_tree(tree);
    }
    Ok(report)
}

/// Steps 1 to 6 of [`snapshot_with`] without recording an Operation or
/// saving WC_State, for callers that record another Operation type with
/// the new Revision (a run closed Operation, Requirement 13.10).
pub fn scan_revision(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
) -> Result<RevisionScan, CliError> {
    let rules = git_wc_rules(repo, None)?;
    scan_revision_with_rules(repo, idx, include, &[], rules, None)
}

/// [`scan_revision`] over a caller-supplied object store. Objects written
/// while scanning remain the caller's responsibility; no batch is finished
/// here.
pub fn scan_revision_with_store(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_at(repo, idx, include, scan_store, None)
}

/// [`scan_revision`] over a caller-supplied object store with an optional
/// explicit revision timestamp. Objects written while scanning remain the
/// caller's responsibility; no batch is finished here.
pub fn scan_revision_with_store_at(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
) -> Result<RevisionScan, CliError> {
    let rules = git_wc_rules_read_only(repo)?;
    pqvcs_cli_wc::wc::scan::scan_revision_with_store_at(
        repo,
        idx,
        include,
        scan_store,
        change_time,
        rules,
    )
}

/// [`scan_revision`] over a caller-supplied object store, reusing cached
/// [`BridgeContext`] state. Objects written while scanning remain the caller's
/// responsibility; no batch is finished here.
pub fn scan_revision_with_store_and_context(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    ctx: Option<&mut BridgeContext>,
) -> Result<RevisionScan, CliError> {
    scan_revision_for_save_with_context(repo, idx, include, scan_store, ctx, true)
}

/// Like [`scan_revision_with_store_and_context`], controlling whether the
/// intermediate snapshot `Change` and `View` objects are persisted to `scan_store`.
pub(crate) fn scan_revision_for_save_with_context(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    mut ctx: Option<&mut BridgeContext>,
    persist_snapshot_records: bool,
) -> Result<RevisionScan, CliError> {
    let cached_wc_state = ctx.as_deref_mut().and_then(BridgeContext::take_wc_state);
    let rules = git_wc_rules(repo, ctx)?;
    pqvcs_cli_wc::wc::scan::scan_revision_with_store_and_rules_options(
        repo,
        idx,
        include,
        &[],
        scan_store,
        None,
        rules,
        cached_wc_state,
        persist_snapshot_records,
    )
}

/// Read-only variant of [`scan_revision_for_save_with_context`] for pre-editor
/// scans under `LockMode::Read` that must not write `.ord/git/config-cache`.
pub(crate) fn scan_revision_for_save_read_only(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    persist_snapshot_records: bool,
) -> Result<RevisionScan, CliError> {
    let rules = git_wc_rules_read_only(repo)?;
    pqvcs_cli_wc::wc::scan::scan_revision_with_store_and_rules_options(
        repo,
        idx,
        include,
        &[],
        scan_store,
        None,
        rules,
        None,
        persist_snapshot_records,
    )
}

/// Fast stat-only verification that the working copy still matches `state`,
/// reusing cached [`BridgeContext`] Git rules.
pub fn verify_wc_matches_state_with_context(
    repo: &Repo,
    state: &pqvcs_cli_core::wc::state::WcState,
    ctx: Option<&mut BridgeContext>,
) -> Result<bool, CliError> {
    let rules = git_wc_rules(repo, ctx)?;
    verify_wc_matches_state(repo, state, &rules)
}
