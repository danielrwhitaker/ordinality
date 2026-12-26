//! Read-first preflight for `ord status` under `LockMode::Read`.

use std::fs::{self, TryLockError};
use std::io;

use pqvcs_cli_engine::wc::scan::scan_revision_with_store_and_context_read_only;
use pqvcs_cli_git::git::import::has_pending_import_with_context;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::record::op_type;

use super::{
    collect_status, collect_status_with_store, emit_scan_warnings, revision_prefix, StatusReport,
};
use crate::commands::{
    can_skip_export_without_mapping, finish_with_context, prepare_for_status, BridgeContext,
    RunContext,
};
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::state::{PathState, WcState};

/// Outcome of the read-first `ord status` preflight.
pub(super) enum PreflightOutcome {
    /// No mutation was required; status output has already been emitted under
    /// `LockMode::Read`.
    Completed,
    /// Pending recovery, import, snapshot, `wc-state` update, or export
    /// requires releasing `LockMode::Read` and re-running under `LockMode::Write`.
    UpgradeRequired,
}

/// Attempts to serve `ord status` strictly under `LockMode::Read` without
/// touching `.ord/lock.info`, acquiring `LOCK_EX`, or canonicalizing the key
/// store. Returns [`PreflightOutcome::UpgradeRequired`] as soon as any
/// mutation is detected so the caller can release the read lock and re-run
/// under `LockMode::Write`.
pub(super) fn try_status_read_first(
    ctx: &RunContext,
    emit: &mut impl FnMut(&StatusReport) -> Result<(), CliError>,
) -> Result<PreflightOutcome, CliError> {
    let is_json = ctx.is_json();
    let repo = ctx.open_repo(LockMode::Read)?;
    let (idx, read_report) = OpIndex::open_read_only(&repo)?;
    if read_report.unrecovered_tail_bytes != 0 || idx.current_view().is_none() {
        return Ok(PreflightOutcome::UpgradeRequired);
    }
    if has_pending_marker(&repo)? {
        return Ok(PreflightOutcome::UpgradeRequired);
    }
    let wc_state = WcState::load_optional(&repo)?;
    if wc_state.as_ref().is_some_and(|state| {
        state
            .records
            .iter()
            .any(|(_, record)| matches!(record.state, PathState::Pending { .. }))
    }) {
        return Ok(PreflightOutcome::UpgradeRequired);
    }
    if has_dead_agent_run(&repo, &idx)? {
        return Ok(PreflightOutcome::UpgradeRequired);
    }
    let mut bridge = BridgeContext::default();
    if let Some(state) = wc_state {
        bridge.set_wc_state(state);
    }
    let colocated = bridge.is_colocated(&repo);
    if colocated {
        if bridge.export_pending(&repo) {
            return Ok(PreflightOutcome::UpgradeRequired);
        }
        if has_pending_import_with_context(&repo, &idx, &mut bridge)? {
            return Ok(PreflightOutcome::UpgradeRequired);
        }
    }
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let mut scan = scan_revision_with_store_and_context_read_only(
        &repo,
        &idx,
        &[],
        &overlay,
        Some(&mut bridge),
        false,
    )?;
    if scan.changed.is_some() || scan.save_state() {
        return Ok(PreflightOutcome::UpgradeRequired);
    }
    if let Some(tree) = scan.take_snapshot_tree() {
        bridge.set_snapshot_tree(tree);
    }
    bridge.set_wc_state(scan.state);
    if colocated && !can_skip_export_without_mapping(&repo, &idx, Some(&mut bridge))? {
        return Ok(PreflightOutcome::UpgradeRequired);
    }
    let mut warnings = Vec::new();
    emit_scan_warnings(&scan.report, is_json, ctx, &mut warnings);
    let status_report =
        collect_status_with_store(&repo, &overlay, &idx, &scan.report, &mut bridge, warnings)?;
    emit(&status_report)?;
    Ok(PreflightOutcome::Completed)
}

/// Read-only check for dead agent runs: when no `RUN_START` is open, performs
/// zero filesystem calls; when an open run's `active` file is unlocked by its
/// wrapper (`try_lock_shared` succeeds), signals an upgrade so the write path
/// can close it.
fn has_dead_agent_run(repo: &Repo, idx: &OpIndex) -> Result<bool, CliError> {
    for op in idx.ops() {
        if op.op_type != op_type::RUN_START || !idx.run_is_open(&op.op_id) {
            continue;
        }
        let Some(run) = op.run.as_deref().and_then(|r| <[u8; 16]>::try_from(r).ok()) else {
            continue;
        };
        let path = repo
            .dir()
            .join("runs")
            .join(hex::encode(run))
            .join("active");
        let file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return Ok(true),
        };
        match file.try_lock_shared() {
            Ok(()) => return Ok(true),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(_)) => return Ok(true),
        }
    }
    Ok(false)
}

/// Reports whether `.ord/checkout-pending` exists without mutating the repository.
fn has_pending_marker(repo: &Repo) -> Result<bool, CliError> {
    let path = repo.dir().join(checkout::MARKER);
    match fs::metadata(&path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::io(path.as_path(), e)),
    }
}

/// Executes the write-locked `ord status` path after preflight detects required
/// recovery, import, snapshot, `wc-state` update, or export work.
pub(super) fn status_write_path(
    ctx: &RunContext,
    mut emit: impl FnMut(&StatusReport) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let is_json = ctx.is_json();
    let repo = ctx.open_repo(LockMode::Write)?;
    let (mut idx, open_report) = OpIndex::open(&repo)?;
    let mut warnings = Vec::new();
    if open_report.discarded_tail_bytes != 0 {
        let warning = format!(
            "discarded {} bytes of an unacknowledged operation log tail into a sidecar file",
            open_report.discarded_tail_bytes
        );
        if is_json {
            warnings.push(warning);
        } else {
            ctx.presentation().warn(&warning);
        }
    }
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let ops_before = idx.ops().len();
    let snapshot = prepare_for_status(&repo, &mut idx, &signer, signer.verified_key_store());
    let snapshot_op = if idx.ops().len() == ops_before {
        None
    } else {
        idx.ops().last().map(|op| op.op_id.clone())
    };
    let (report, mut bridge) = match snapshot {
        Ok(prepared) => prepared,
        Err(source) => {
            return Err(match snapshot_op {
                Some(op) => CliError::RecordedThenFailed {
                    op: revision_prefix(&op),
                    source: Box::new(source),
                },
                None => source,
            });
        }
    };
    let result = (|| {
        emit_scan_warnings(&report, is_json, ctx, &mut warnings);
        if bridge.wc_state().is_none() {
            bridge.set_wc_state(WcState::load(&repo)?);
        }
        let status_report = collect_status(&repo, &idx, &report, &mut bridge, warnings)?;
        emit(&status_report)?;
        finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
    })();
    if let Err(source) = result {
        return Err(match snapshot_op {
            Some(op) => CliError::RecordedThenFailed {
                op: revision_prefix(&op),
                source: Box::new(source),
            },
            None => source,
        });
    }
    Ok(())
}
