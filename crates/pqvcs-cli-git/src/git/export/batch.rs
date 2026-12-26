//! Batch-staging and coalesced flush helpers for Git export.

use pqvcs_cli_core::keys::{DynSignerRef, SignerProvider};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::history::View;

use super::super::binary::Git;
use super::super::config::GitConfig;
use super::super::mapping::Mapping;
use super::super::objects::LooseWriter;
use super::super::refs::{self, GitState};
use super::{load_from, stage_export_with_batch, ExportReport};
use crate::bridge_context::DesiredHead;

/// Plans an export with the configuration already read by the sync boundary.
/// Keeping the read there ensures a refused ownership check turns the bridge
/// off before any export object is written, never after the command's own
/// Operation was recorded.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn export_with_config(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    observed: Option<GitState>,
) -> Result<ExportReport, CliError> {
    export_with_config_and_head(repo, idx, signer, mapping, git, cfg, observed, None)
}

/// Plans an export with an optional explicit `HEAD` attachment preference.
#[allow(clippy::too_many_arguments)]
pub(crate) fn export_with_config_and_head(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    observed: Option<GitState>,
    desired_head: Option<&DesiredHead>,
) -> Result<ExportReport, CliError> {
    let Some(view_id) = idx.current_view() else {
        let observed = match observed {
            Some(state) => state,
            None => refs::read_state_with_mapping(git.git_dir(), cfg, git, Some(mapping))?,
        };
        return Ok(ExportReport {
            observed,
            updates: Vec::new(),
            head: None,
            head_commit: None,
            commits: Vec::new(),
            warnings: Vec::new(),
        });
    };
    let batch = repo.store().batch();
    let view: View = load_from(&batch, view_id)?;
    let (report, writer, _reader) = stage_export_with_batch(
        repo,
        idx,
        &DynSignerRef(signer),
        mapping,
        git,
        cfg,
        observed,
        desired_head,
        &batch,
        &view,
    )?;
    flush_export_batch_and_writer(repo, git, batch, writer)?;
    Ok(report)
}

/// Flushes an `FsStoreBatch` and a `LooseWriter` together, coalescing their
/// two-phase `syncfs` barriers on Linux when `.ord` and `.git` reside on the
/// same filesystem mount.
pub(crate) fn flush_export_batch_and_writer(
    repo: &Repo,
    git: &Git,
    batch: pqvcs_kernel::store::FsStoreBatch,
    writer: LooseWriter,
) -> Result<(), CliError> {
    #[cfg(target_os = "linux")]
    {
        if super::super::sync::same_filesystem(repo.dir(), git.common_dir()) {
            let has_git_objects = writer.has_pending_work();
            let used_syncfs = batch.finish_with_same_mount_publish(has_git_objects, || {
                writer.publish_without_sync()
            })?;
            if !used_syncfs && has_git_objects {
                writer.flush()?;
            }
            return Ok(());
        }
    }
    let _ = (repo, git);
    writer.flush()?;
    batch.finish()?;
    Ok(())
}
