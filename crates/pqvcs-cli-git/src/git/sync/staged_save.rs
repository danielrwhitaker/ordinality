//! Staged colocated save-export and single-attempt export execution.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_cli_core::keys::{DynSignerRef, SignerProvider};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;

use super::super::atomic_write::WriteDurability;
use super::super::binary::Git;
use super::super::colocate;
use super::super::config::GitConfig;
use super::super::export::ExportReport;
use super::super::import::ImportSummary;
use super::super::index;
use super::super::mapping::{self, Mapping};
use super::super::objects::LooseWriter;
use super::super::refs::{self, GitState, HeadUpdate, RefError, RefUpdate};
use super::super::GitUnavailablePolicy;
use super::fault;
use super::{
    apply_carried_deletions, apply_refs_and_head_with_barrier, copy_state, copy_updates,
    deletion_names, derive_post_export_state, export_with_context, filter_updates,
    first_sync_has_unreconciled_commit, head_commit, import_interference_if_needed, load,
    mark_plan_with_cache, marker_exists, parse_marker, perform_index_update_with_barrier,
    planned_interference, planned_refs, print_warning, record_export_operation_with_barrier,
    remove_marker, remove_marker_coalesced, resolve_git_and_config, same_git_state,
    state_from_sync, store_in, summarize_ref_updates, sync_ref_map, write_marker,
    write_marker_with_durability, ApplyRefsError, ApplyRefsOutcome, AttemptError, AttemptOutcome,
    BridgeContext, ExportSummary, MarkPlan, Marker,
};
use crate::bridge_context::{BridgeContextGitExt, DesiredHead};

#[cfg(target_os = "linux")]
pub(crate) fn same_filesystem(a: &std::path::Path, b: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev(),
        _ => false,
    }
}

pub(super) fn can_defer_linux_barrier(repo: &Repo, git: &Git) -> bool {
    #[cfg(target_os = "linux")]
    {
        same_filesystem(repo.dir(), git.common_dir())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (repo, git);
        false
    }
}

/// Runs export steps 3 to 6 for a planned export.
#[allow(clippy::too_many_arguments)]
pub(super) fn export_once(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &dyn SignerProvider,
    mapping: &Mapping,
    expected: Option<&GitState>,
    mut ctx: Option<&mut BridgeContext>,
    carried_deletions: &BTreeSet<Vec<u8>>,
    desired_head: Option<&DesiredHead>,
    policy: GitUnavailablePolicy,
) -> Result<AttemptOutcome, AttemptError> {
    colocate::validate_dot_git(repo.root())?;
    let Some((git, cfg)) = resolve_git_and_config(repo, ctx.as_deref_mut(), policy)? else {
        return Ok(AttemptOutcome::Unavailable);
    };
    let interrupted_export = marker_exists(repo);
    let observed = ctx
        .as_deref_mut()
        .and_then(BridgeContextGitExt::take_git_state);
    let initial_state = if interrupted_export { None } else { observed };
    let export_batch = repo.store().batch();
    let (report, writer, reader) = if let Some(view_id) = idx.current_view() {
        let view: View = load(repo, view_id)?;
        let (report, writer, reader) = super::super::export::stage_export_with_batch(
            repo,
            idx,
            signer,
            mapping,
            &git,
            &cfg,
            initial_state,
            desired_head,
            &export_batch,
            &view,
        )?;
        (report, Some(writer), reader)
    } else {
        let observed = match initial_state {
            Some(state) => state,
            None => refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(mapping))?,
        };
        (
            ExportReport {
                observed,
                updates: Vec::new(),
                head: None,
                head_commit: None,
                commits: Vec::new(),
                warnings: Vec::new(),
            },
            None,
            None,
        )
    };
    for warning in &report.warnings {
        print_warning(warning);
    }

    let operation = index::in_progress(git.git_dir())?;
    let attached = match &report.observed.head {
        HeadState::Attached(name) | HeadState::Unborn(name) => Some(name.as_slice()),
        HeadState::Detached(_) => None,
    };
    let mut updates = copy_updates(&report.updates);
    apply_carried_deletions(repo, idx, &report, &mut updates, carried_deletions)?;
    let (updates, mut deferred_for_operation) = filter_updates(updates, operation, attached);
    let stale_observation = (!interrupted_export || operation.is_none())
        && match expected {
            Some(expected) => !same_git_state(&report.observed, expected),
            None => first_sync_has_unreconciled_commit(&report.observed),
        };
    if stale_observation {
        if let Some(ctx) = ctx {
            ctx.set_git(git);
            ctx.set_config(cfg);
        }
        return Err(AttemptError::MovedInRefs {
            deletions: deletion_names(&updates),
        });
    }
    let planned_ref_map = planned_refs(&report.observed, &updates);
    let head = match &report.head {
        Some(target) if operation.is_some() => {
            deferred_for_operation = true;
            print_warning(&format!(
                "left HEAD unchanged while a Git {} is in progress; finish or abort it in Git, then run 'ord git sync'",
                operation.unwrap_or("operation")
            ));
            None
        }
        Some(target) => {
            let head_ref_ready = match target {
                HeadState::Attached(name) => {
                    planned_ref_map.get(name) == report.head_commit.as_ref()
                }
                HeadState::Detached(_) | HeadState::Unborn(_) => true,
            };
            if head_ref_ready {
                Some(target.clone())
            } else {
                None
            }
        }
        None => None,
    };

    let marks = mark_plan_with_cache(
        repo,
        ctx.as_deref().and_then(BridgeContext::wc_state),
        ctx.as_deref().and_then(BridgeContext::bridge_marked),
    )?;
    let marks_changed = marks.changed;
    let first_sync = mapping.sync_point().is_none();
    let old_marker = if interrupted_export {
        Some(parse_marker(repo, cfg.object_format)?)
    } else {
        None
    };
    let index_base_commit = if let Some(old_marker) = &old_marker {
        if let Some(commit) = &old_marker.before_head_commit {
            commit.clone()
        } else if let Some(from) = &old_marker.from {
            let sync: GitSyncRecord = load(repo, from)?;
            head_commit(&sync.head, &sync_ref_map(&sync))
        } else {
            None
        }
    } else {
        report.observed.head_commit().cloned()
    };
    let pending_index_work = old_marker.as_ref().is_some_and(|old| {
        old.index.is_some() || index_base_commit != report.observed.head_commit().cloned()
    });
    if report.commits.is_empty()
        && updates.is_empty()
        && head.is_none()
        && !marks_changed
        && !first_sync
        && !pending_index_work
    {
        if let Some(writer) = writer {
            super::super::export::flush_export_batch_and_writer(repo, &git, export_batch, writer)?;
        } else {
            export_batch.finish()?;
        }
        let reconciled = report.warnings.is_empty() && !deferred_for_operation;
        if interrupted_export && reconciled && operation.is_none() {
            remove_marker(repo)?;
        }
        let summary = ExportSummary {
            warnings: report.warnings,
            ..ExportSummary::default()
        };
        if let Some(ctx) = ctx {
            ctx.set_git(git);
            ctx.set_config(cfg);
        }
        return Ok(AttemptOutcome::NoWrite {
            state: report.observed,
            reconciled,
            summary,
        });
    }

    let summary = ExportSummary {
        commits: report.commits.len(),
        updates: summarize_ref_updates(&updates),
        head: head.clone(),
        warnings: report.warnings,
        reimported: ImportSummary::default(),
        unavailable: false,
    };

    let planned_head = head.clone().unwrap_or_else(|| report.observed.head.clone());
    let commit_records: Vec<ObjectId> = report
        .commits
        .iter()
        .map(|commit| commit.record.clone())
        .collect();
    let planned = GitSyncRecord::new(
        cfg.object_format,
        planned_head,
        planned_ref_map.into_iter().collect(),
        commit_records.clone(),
        Vec::new(),
    )?;
    let planned_id = store_in(&export_batch, &planned)?;
    if let Some(writer) = writer {
        super::super::export::flush_export_batch_and_writer(repo, &git, export_batch, writer)?;
    } else {
        export_batch.finish()?;
    }
    let from = idx.git_syncs().last().cloned();
    let mut marker = Marker {
        sync: planned_id,
        from,
        before_head: Some(report.observed.head.clone()),
        before_head_commit: Some(index_base_commit.clone()),
        before_refs: Some({
            let mut before: BTreeMap<Vec<u8>, Option<GitId>> = report
                .observed
                .refs
                .iter()
                .map(|(name, value)| (name.clone(), Some(value.clone())))
                .collect();
            for update in &updates {
                before
                    .entry(update.name.clone())
                    .or_insert_with(|| update.old.clone());
            }
            before
        }),
        index: None,
        rescue: None,
        exported: None,
        operation_cursor: Some(idx.ops().len()),
    };
    write_marker(repo, &marker)?;
    fault::hit(fault::Point::MarkerWritten)?;

    let defer_barrier = can_defer_linux_barrier(repo, &git);
    let head_update = head.map(|new| HeadUpdate {
        new,
        old: report.observed.head.clone(),
    });
    let apply_outcome =
        match apply_refs_and_head_with_barrier(&cfg, &git, &updates, head_update, defer_barrier) {
            Ok(outcome) => outcome,
            Err(error) => {
                if let Some(ctx) = ctx {
                    ctx.set_git(git);
                    ctx.set_config(cfg);
                }
                if matches!(error, ApplyRefsError::Refs(RefError::Moved)) {
                    return Err(AttemptError::MovedInRefs {
                        deletions: deletion_names(&updates),
                    });
                }
                return Err(AttemptError::Cli(error.into_cli()));
            }
        };

    let pending = perform_index_update_with_barrier(
        repo,
        idx,
        signer,
        &git,
        &cfg,
        index_base_commit.as_ref(),
        mapping,
        &planned,
        &mut marker,
        Some(&marks),
        defer_barrier,
        reader,
    )?;
    let actual_state =
        if apply_outcome == ApplyRefsOutcome::Atomic && !pending && !interrupted_export {
            let derived = derive_post_export_state(&report.observed, &updates, &planned.head);
            let (current_head, current_commit) =
                refs::read_head_and_commit(git.git_dir(), &cfg, &git)?;
            if current_head == planned.head && current_commit.as_ref() == derived.head_commit() {
                derived
            } else {
                refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(mapping))?
            }
        } else {
            refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(mapping))?
        };
    let interference = planned_interference(&planned, &actual_state);
    let exported = record_export_operation_with_barrier(
        repo,
        idx,
        signer,
        cfg.object_format,
        copy_state(&actual_state),
        &commit_records,
        None,
        defer_barrier,
    )?;
    import_interference_if_needed(
        repo,
        idx,
        signer,
        &cfg,
        Some(&report.observed),
        &actual_state,
        &interference,
    )?;
    if pending {
        marker.exported = Some(exported);
        write_marker(repo, &marker)?;
    } else {
        remove_marker_coalesced(repo, defer_barrier)?;
    }
    if let Some(ctx) = ctx {
        ctx.set_git(git);
        ctx.set_config(cfg);
    }
    Ok(AttemptOutcome::Written(summary))
}

/// A colocated Git export whose loose objects, `GitCommitRecord`s, and planned
/// `GitSyncRecord` have been staged into the caller's `FsStoreBatch` before
/// `ord save` flushes objects or appends to `.ord/oplog`.
pub struct StagedSaveExport {
    git: Git,
    cfg: GitConfig,
    mapping: Mapping,
    report: ExportReport,
    writer: Option<LooseWriter>,
    reader: Option<super::super::objects::CatFile>,
    updates: Vec<RefUpdate>,
    head: Option<HeadState>,
    marks: MarkPlan,
    planned: GitSyncRecord,
    commit_records: Vec<ObjectId>,
    index_base_commit: Option<GitId>,
    marker: Marker,
    defer_barrier: bool,
}

impl std::fmt::Debug for StagedSaveExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedSaveExport")
            .field("updates", &self.updates.len())
            .field("commits", &self.commit_records.len())
            .field("defer_barrier", &self.defer_barrier)
            .finish_non_exhaustive()
    }
}

impl StagedSaveExport {
    /// Flushes `batch` together with the staged Git loose objects, coalescing
    /// their two-phase `syncfs` barriers on Linux when on the same mount.
    pub fn flush_with_batch(
        &mut self,
        repo: &Repo,
        batch: pqvcs_kernel::store::FsStoreBatch,
    ) -> Result<(), CliError> {
        if let Some(writer) = self.writer.take() {
            super::super::export::flush_export_batch_and_writer(repo, &self.git, batch, writer)
        } else {
            batch.finish()?;
            Ok(())
        }
    }

    /// Writes `.ord/git/export-pending` before the coalesced oplog sync
    /// barrier (using `WriteDurability::NONE` on Linux same-mount so the oplog
    /// `syncfs` makes the marker, `wc-rev`, `wc-state`, and `oplog` durable
    /// together).
    pub fn write_marker_for_oplog(
        &mut self,
        repo: &Repo,
        operation_cursor: usize,
    ) -> Result<(), CliError> {
        self.marker.operation_cursor = Some(operation_cursor);
        let durability = if self.defer_barrier {
            WriteDurability::NONE
        } else {
            WriteDurability::FULL
        };
        write_marker_with_durability(repo, &self.marker, durability)
    }

    /// Applies Git refs, `HEAD`, index update, and records `GIT_EXPORT` after
    /// `SNAPSHOT`+`SAVE` and the export marker are durable.
    pub fn finish(
        self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &(impl SignerProvider + ?Sized),
        bridge: &mut BridgeContext,
    ) -> Result<(), CliError> {
        self.finish_dyn(repo, idx, &DynSignerRef(signer), bridge)
    }

    fn finish_dyn(
        mut self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        bridge: &mut BridgeContext,
    ) -> Result<(), CliError> {
        fault::hit(fault::Point::MarkerWritten)?;
        for warning in &self.report.warnings {
            print_warning(warning);
        }
        bridge.invalidate_export_pending();

        let head_update = self.head.take().map(|new| HeadUpdate {
            new,
            old: self.report.observed.head.clone(),
        });
        let apply_outcome = match apply_refs_and_head_with_barrier(
            &self.cfg,
            &self.git,
            &self.updates,
            head_update,
            self.defer_barrier,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                let mapping = self.mapping;
                bridge.set_git(self.git);
                bridge.set_config(self.cfg);
                if matches!(error, ApplyRefsError::Refs(RefError::Moved)) {
                    let _ = remove_marker_coalesced(repo, false);
                    export_with_context(repo, idx, signer, &mapping, Some(bridge))?;
                    bridge.invalidate_after_export();
                    return Ok(());
                }
                return Err(error.into_cli());
            }
        };

        let pending = perform_index_update_with_barrier(
            repo,
            idx,
            signer,
            &self.git,
            &self.cfg,
            self.index_base_commit.as_ref(),
            &self.mapping,
            &self.planned,
            &mut self.marker,
            Some(&self.marks),
            self.defer_barrier,
            self.reader.take(),
        )?;
        let actual_state = if apply_outcome == ApplyRefsOutcome::Atomic && !pending {
            let derived =
                derive_post_export_state(&self.report.observed, &self.updates, &self.planned.head);
            let (current_head, current_commit) =
                refs::read_head_and_commit(self.git.git_dir(), &self.cfg, &self.git)?;
            if current_head == self.planned.head && current_commit.as_ref() == derived.head_commit()
            {
                derived
            } else {
                refs::read_state_with_mapping(
                    self.git.git_dir(),
                    &self.cfg,
                    &self.git,
                    Some(&self.mapping),
                )?
            }
        } else {
            refs::read_state_with_mapping(
                self.git.git_dir(),
                &self.cfg,
                &self.git,
                Some(&self.mapping),
            )?
        };
        let interference = planned_interference(&self.planned, &actual_state);
        let exported = record_export_operation_with_barrier(
            repo,
            idx,
            signer,
            self.cfg.object_format,
            copy_state(&actual_state),
            &self.commit_records,
            None,
            self.defer_barrier,
        )?;
        import_interference_if_needed(
            repo,
            idx,
            signer,
            &self.cfg,
            Some(&self.report.observed),
            &actual_state,
            &interference,
        )?;
        if pending {
            self.marker.exported = Some(exported);
            write_marker(repo, &self.marker)?;
        } else {
            remove_marker_coalesced(repo, self.defer_barrier)?;
        }
        bridge.set_git(self.git);
        bridge.set_config(self.cfg);
        bridge.invalidate_after_export();
        Ok(())
    }
}

/// Result of attempting to stage a colocated Git export inside `ord save`.
#[derive(Debug)]
pub enum StagedSaveExportOutcome {
    /// Export objects and planned sync record were staged into `batch`.
    Staged(Box<StagedSaveExport>),
    /// Fall back to the standard post-save `finish_with_context` path.
    Fallback,
    /// Git is unavailable or refused repository ownership for this command;
    /// the warning has already been emitted and post-save export should be skipped.
    Unavailable,
}

/// Attempts to stage a colocated Git export for `ord save` into the same
/// `FsStoreBatch` as the native save objects.
#[allow(clippy::too_many_arguments)]
pub fn try_stage_save_export(
    repo: &Repo,
    idx: &OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    batch: &pqvcs_kernel::store::FsStoreBatch,
    next_view: &View,
    wc_state: &WcState,
    bridge: &mut BridgeContext,
) -> Result<StagedSaveExportOutcome, CliError> {
    try_stage_save_export_dyn(
        repo,
        idx,
        &DynSignerRef(signer),
        batch,
        next_view,
        wc_state,
        bridge,
    )
}

#[allow(clippy::too_many_arguments)]
fn try_stage_save_export_dyn(
    repo: &Repo,
    idx: &OpIndex,
    signer: &dyn SignerProvider,
    batch: &pqvcs_kernel::store::FsStoreBatch,
    next_view: &View,
    wc_state: &WcState,
    bridge: &mut BridgeContext,
) -> Result<StagedSaveExportOutcome, CliError> {
    if !bridge.is_colocated(repo)
        || idx.has_git_recovery_interference()
        || bridge.export_pending(repo)
    {
        return Ok(StagedSaveExportOutcome::Fallback);
    }
    if colocate::validate_dot_git(repo.root()).is_err() {
        return Ok(StagedSaveExportOutcome::Fallback);
    }
    let Some((git, cfg)) =
        resolve_git_and_config(repo, Some(bridge), GitUnavailablePolicy::WarnAndContinue)?
    else {
        return Ok(StagedSaveExportOutcome::Unavailable);
    };
    if index::in_progress(git.git_dir())?.is_some() {
        bridge.set_git(git);
        bridge.set_config(cfg);
        return Ok(StagedSaveExportOutcome::Fallback);
    }
    let mapping = match bridge.take_mapping(idx) {
        Some(mapping) => mapping,
        None => mapping::load(repo, idx)?,
    };
    let observed = bridge.take_git_state();
    let desired_head = bridge.take_desired_head();
    let (report, writer, reader) = super::super::export::stage_export_with_batch(
        repo,
        idx,
        signer,
        &mapping,
        &git,
        &cfg,
        observed,
        desired_head.as_ref(),
        batch,
        next_view,
    )?;

    let expected = mapping.sync_point().map(state_from_sync);
    let stale_observation = match expected.as_ref() {
        Some(expected) => !same_git_state(&report.observed, expected),
        None => first_sync_has_unreconciled_commit(&report.observed),
    };
    if stale_observation {
        bridge.set_git(git);
        bridge.set_config(cfg);
        bridge.set_mapping(idx, mapping);
        if let Some(desired) = desired_head {
            bridge.set_desired_head(desired);
        }
        return Ok(StagedSaveExportOutcome::Fallback);
    }

    let updates = copy_updates(&report.updates);
    let planned_ref_map = planned_refs(&report.observed, &updates);
    let head = match &report.head {
        Some(target) => {
            let head_ref_ready = match target {
                HeadState::Attached(name) => {
                    planned_ref_map.get(name) == report.head_commit.as_ref()
                }
                HeadState::Detached(_) | HeadState::Unborn(_) => true,
            };
            if head_ref_ready {
                Some(target.clone())
            } else {
                None
            }
        }
        None => None,
    };

    let marks = mark_plan_with_cache(repo, Some(wc_state), bridge.bridge_marked())?;
    let first_sync = mapping.sync_point().is_none();
    if report.commits.is_empty()
        && updates.is_empty()
        && head.is_none()
        && !marks.changed
        && !first_sync
    {
        bridge.set_git(git);
        bridge.set_config(cfg);
        bridge.set_mapping(idx, mapping);
        return Ok(StagedSaveExportOutcome::Fallback);
    }

    let planned_head = head.clone().unwrap_or_else(|| report.observed.head.clone());
    let commit_records: Vec<ObjectId> = report
        .commits
        .iter()
        .map(|commit| commit.record.clone())
        .collect();
    let planned = GitSyncRecord::new(
        cfg.object_format,
        planned_head,
        planned_ref_map.into_iter().collect(),
        commit_records.clone(),
        Vec::new(),
    )?;
    let planned_id = store_in(batch, &planned)?;
    let index_base_commit = report.observed.head_commit().cloned();
    let from = idx.git_syncs().last().cloned();
    let before_refs = {
        let mut before: BTreeMap<Vec<u8>, Option<GitId>> = report
            .observed
            .refs
            .iter()
            .map(|(name, value)| (name.clone(), Some(value.clone())))
            .collect();
        for update in &updates {
            before
                .entry(update.name.clone())
                .or_insert_with(|| update.old.clone());
        }
        before
    };
    let marker = Marker {
        sync: planned_id,
        from,
        before_head: Some(report.observed.head.clone()),
        before_head_commit: Some(index_base_commit.clone()),
        before_refs: Some(before_refs),
        index: None,
        rescue: None,
        exported: None,
        operation_cursor: None,
    };
    let defer_barrier = can_defer_linux_barrier(repo, &git);

    Ok(StagedSaveExportOutcome::Staged(Box::new(
        StagedSaveExport {
            git,
            cfg,
            mapping,
            report,
            writer: Some(writer),
            reader,
            updates,
            head,
            marks,
            planned,
            commit_records,
            index_base_commit,
            marker,
            defer_barrier,
        },
    )))
}
