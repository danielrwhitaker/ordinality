//! Pre-prune safety guard and `--force` rescue helpers for `ord gc`.

use std::fmt::Write as _;
use std::path::Path;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::super::orphan::{self, OrphanItem, OrphanReport, WorkingCopyMetadataStatus};
use super::GcArgs;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::keys::{device_signer, AGENT_KEY_VAR, AGENT_RUN_VAR};
use crate::ops::record;
use crate::repo::{LockProbeStatus, Repo};
use crate::wc::scan::scan_revision_with_store;
use crate::wc::RESCUE_DESCRIPTION;

pub(super) struct GuardOutcome {
    pub(super) guard_blocked: bool,
    pub(super) blocking_orphans: Vec<OrphanItem>,
    pub(super) rescued_revision: Option<String>,
}

pub(super) fn evaluate_guard(
    repo: &Repo,
    args: &GcArgs,
    now_ms: u64,
    key_store_dir: Option<&Path>,
) -> Result<GuardOutcome, CliError> {
    if args.force && in_agent_env() {
        return Err(CliError::AgentGcForce);
    }

    // Run the shared read-only orphan scanner before any packing or deletion.
    let orphan_report = {
        let idx = super::super::open_index_read_only(repo)?;
        orphan::scan_repo(repo, &idx, LockProbeStatus::Available)?
    };
    let blocking_orphans: Vec<OrphanItem> = orphan_report
        .blocking_items()
        .into_iter()
        .cloned()
        .collect();
    let guard_blocked = !blocking_orphans.is_empty();

    if !args.dry_run && guard_blocked && !args.force {
        return Err(CliError::GcBlocked(format_gc_blocked(&orphan_report)));
    }
    if !args.dry_run
        && let WorkingCopyMetadataStatus::Error(ref msg) = orphan_report.metadata_status
    {
        return Err(CliError::corrupt_local_metadata(
            repo.workspace_dir(),
            msg.clone(),
        ));
    }

    // Under `--force` (human-only), record a `RESCUE` (9) forward op for unsaved
    // working-copy files BEFORE computing reachability and pruning.
    let rescued_revision = if !args.dry_run && args.force && orphan_report.has_unsaved_files() {
        record_force_rescue(repo, now_ms, key_store_dir)?
    } else {
        None
    };

    Ok(GuardOutcome {
        guard_blocked,
        blocking_orphans,
        rescued_revision,
    })
}

pub(super) fn in_agent_env() -> bool {
    [AGENT_RUN_VAR, AGENT_KEY_VAR]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

pub(super) fn format_gc_blocked(report: &OrphanReport) -> String {
    let blocking = report.blocking_items();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "gc refused: found {} blocking orphan item(s) with locally-only work or pending recovery markers",
        blocking.len()
    );
    let _ = writeln!(
        out,
        "kept: all objects, temp files, and discarded sidecars remain untouched"
    );
    for item in &blocking {
        let _ = writeln!(
            out,
            "  - [{}] {}: {}",
            item.class.label(),
            item.id,
            item.summary
        );
        let _ = writeln!(out, "    next: run '{}'", item.recovery_command);
    }
    let _ = write!(
        out,
        "next: resolve the item(s) above (or run 'ord doctor' for full details); a human may pass 'ord gc --force' to record a RESCUE (9) operation for unsaved files and continue"
    );
    out
}

/// Records a `RESCUE` (9) forward operation capturing unsaved working-copy
/// edits before `ord gc --force` proceeds.
pub(super) fn record_force_rescue(
    repo: &Repo,
    now_ms: u64,
    key_store_dir: Option<&Path>,
) -> Result<Option<String>, CliError> {
    let mut idx = super::super::open_index_write(repo)?;
    let Some(view_id) = idx.current_view().cloned() else {
        return Ok(None);
    };
    let scan = scan_revision_with_store(repo, &idx, &[], repo.store())?;
    let Some((_, snap_rev)) = scan.changed else {
        return Ok(None);
    };
    let scanned_change =
        Change::decode(&repo.store().get(&snap_rev)?).map_err(KernelError::from)?;
    let view = load_view(repo.store(), &view_id)?;
    let rescue_change = Change {
        id: ChangeId::random()?,
        parents: vec![view.working_copy.clone()],
        predecessors: Vec::new(),
        tree: scanned_change.tree,
        description: RESCUE_DESCRIPTION.to_vec(),
        time: now_ms,
    };
    let encoded = rescue_change.encode()?;
    let rescue_rev = repo.with_store_batch(|batch| batch.put(&encoded).map_err(CliError::from))?;
    let key_store = match key_store_dir {
        Some(dir) => KeyStore::file(dir.to_path_buf()),
        None => crate::keys::device_key_store()?,
    };
    let mut notice = Vec::new();
    let device = device_signer(repo, &key_store, &mut notice)?;
    if !notice.is_empty() {
        for line in String::from_utf8_lossy(&notice).lines() {
            pqvcs_cli_core::stderr::write_line(line);
        }
    }
    record(
        repo,
        &mut idx,
        &device,
        op_type::RESCUE,
        &view,
        std::slice::from_ref(&rescue_rev),
        None,
    )?;
    let rendered = hex::encode(rescue_rev.digest());
    Ok(Some(rendered.get(..8).unwrap_or(&rendered).to_owned()))
}
