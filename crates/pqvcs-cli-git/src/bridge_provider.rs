//! [`pqvcs_cli_bridge_api::BridgeProvider`] implementation backed by
//! `pqvcs-cli-git`.

use std::collections::{BTreeMap, HashSet};

use pqvcs_cli_bridge_api::{
    BridgeContext, BridgeProvider, ExportResumePolicy, ExportSummary, GitUnavailablePolicy,
    ImportSummary,
};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::bridge_context::{git_wc_rules, git_wc_rules_read_only, BridgeContextGitExt};
use crate::git::colocate;
use crate::git::config::{self, FoundGitConfig};
use crate::git::drift;
use crate::git::import;
use crate::git::index;
use crate::git::mapping::{self, Mapping};
use crate::git::sync;

#[derive(Debug)]
struct GitBridgeProvider;

static GIT_BRIDGE_PROVIDER: GitBridgeProvider = GitBridgeProvider;

/// Registers `pqvcs-cli-git`'s [`BridgeProvider`] implementation with
/// `pqvcs-cli-bridge-api`. Subsequent calls are harmless no-ops.
pub fn register_bridge_provider() {
    pqvcs_cli_bridge_api::register_bridge_provider(&GIT_BRIDGE_PROVIDER);
}

fn load_object<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

/// Whether any Revision reachable from the View, apart from the working-copy
/// change itself, has no mapped Git commit. Mapped revisions end the walk,
/// matching export's ancestry search.
fn mapping_lacks_exportable_revision(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    view: &View,
    working_copy: Option<&Change>,
) -> Result<bool, CliError> {
    let loaded_working;
    let working = match working_copy {
        Some(change) => change,
        None => {
            loaded_working = load_object(repo, repo.workspace_working_copy(view)?)?;
            &loaded_working
        }
    };
    let mut work: Vec<ObjectId> = working.parents.clone();
    work.extend(view.branches().iter().map(|(_, revision)| revision.clone()));
    work.extend(view.tags().iter().map(|(_, revision)| revision.clone()));
    let mut seen = HashSet::new();
    while let Some(revision) = work.pop() {
        if !seen.insert(revision.clone()) {
            continue;
        }
        if idx
            .creator(&revision)
            .is_some_and(|operation| operation.undone)
        {
            continue;
        }
        if mapping.git_for_revision(&revision).is_some() {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

/// Fast-path check that avoids loading `.ord/git/mapping-cache` or decoding
/// `View`/`Change` when cheap preconditions prove no Git export is needed.
fn can_skip_export_without_mapping(
    repo: &Repo,
    idx: &OpIndex,
    mut ctx: Option<&mut BridgeContext>,
) -> Result<bool, CliError> {
    let Some(ctx_ref) = ctx.as_deref() else {
        return Ok(false);
    };
    if ctx_ref.sync_point(idx).is_none() || ctx_ref.desired_head().is_some() {
        return Ok(false);
    }
    let current_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git export needs a current view",
    ))?;
    let exported_current_view = idx
        .ops()
        .iter()
        .rev()
        .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .is_some_and(|op| op.op_type == op_type::GIT_EXPORT && op.output_view == *current_id);
    if !exported_current_view {
        return Ok(false);
    }
    if ctx.as_deref_mut().is_some_and(|c| c.export_pending(repo)) {
        return Ok(false);
    }
    let wc_state = ctx.as_deref().and_then(BridgeContext::wc_state);
    let bridge_marked = ctx.as_deref().and_then(BridgeContext::bridge_marked);
    Ok(!sync::marks_need_update_with_cache(
        repo,
        wc_state,
        bridge_marked,
    )?)
}

fn load_mapping_with_context(
    repo: &Repo,
    idx: &OpIndex,
    ctx: Option<&mut BridgeContext>,
) -> Result<Mapping, CliError> {
    let config_format = match ctx {
        Some(ctx) => ctx.bridge_config(repo)?.map(|bridge| bridge.object_format),
        None => colocate::read_config(repo)?.map(|bridge| bridge.object_format),
    };
    mapping::load_with_format(repo, idx, config_format)
}

fn export_needed(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    mut ctx: Option<&mut BridgeContext>,
) -> Result<bool, CliError> {
    let has_pending = match ctx.as_deref_mut() {
        Some(ctx) => ctx.export_pending(repo),
        None => sync::has_pending_export(repo),
    };
    if mapping.sync_point().is_none() || has_pending {
        return Ok(true);
    }
    let current_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git export needs a current view",
    ))?;
    let changed_since_import = idx
        .ops()
        .iter()
        .rev()
        .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .is_none_or(|op| op.output_view != *current_id);
    if changed_since_import {
        return Ok(true);
    }
    let wc_state = ctx.as_deref().and_then(BridgeContext::wc_state);
    let bridge_marked = ctx.as_deref().and_then(BridgeContext::bridge_marked);
    if sync::marks_need_update_with_cache(repo, wc_state, bridge_marked)? {
        return Ok(true);
    }
    if ctx
        .as_deref()
        .and_then(BridgeContext::desired_head)
        .is_some()
    {
        return Ok(true);
    }
    if let Some((view, working_copy)) = ctx.as_deref().and_then(|c| c.view_change(current_id)) {
        return mapping_lacks_exportable_revision(repo, idx, mapping, view, Some(working_copy));
    }
    let view: View = load_object(repo, current_id)?;
    mapping_lacks_exportable_revision(repo, idx, mapping, &view, None)
}

impl BridgeProvider for GitBridgeProvider {
    fn is_colocated(&self, repo: &Repo, ctx: Option<&mut BridgeContext>) -> bool {
        match ctx {
            Some(ctx) => ctx.is_colocated(repo),
            None => colocate::is_colocated(repo),
        }
    }

    fn git_wc_rules(
        &self,
        repo: &Repo,
        ctx: Option<&mut BridgeContext>,
    ) -> Result<GitWcRules, CliError> {
        git_wc_rules(repo, ctx)
    }

    fn git_wc_rules_read_only(&self, repo: &Repo) -> Result<GitWcRules, CliError> {
        git_wc_rules_read_only(repo)
    }

    fn resume_export(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        ctx: &mut BridgeContext,
        resume_policy: ExportResumePolicy,
        unavailable_policy: GitUnavailablePolicy,
    ) -> Result<(), CliError> {
        match resume_policy {
            ExportResumePolicy::Strict => {
                sync::resume_export_with_context_and_unavailable_policy(
                    repo,
                    idx,
                    signer,
                    ctx,
                    unavailable_policy,
                )?;
            }
            ExportResumePolicy::AllowRecoverySupersede => {
                sync::resume_export_for_recovery_with_context(repo, idx, signer, ctx)?;
            }
        }
        Ok(())
    }

    fn import_before_snapshot(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        ctx: &mut BridgeContext,
        unavailable_policy: GitUnavailablePolicy,
    ) -> Result<ImportSummary, CliError> {
        sync::import_before_snapshot_with_context_and_policy(
            repo,
            idx,
            signer,
            ctx,
            unavailable_policy,
        )
    }

    fn finish_with_context(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        mut ctx: Option<&mut BridgeContext>,
    ) -> Result<(), CliError> {
        let colocated = match ctx.as_deref_mut() {
            Some(ctx) => ctx.is_colocated(repo),
            None => colocate::is_colocated(repo),
        };
        if !colocated {
            return Ok(());
        }
        let cached_mapping = ctx.as_deref_mut().and_then(|c| c.take_mapping(idx));
        if cached_mapping.is_none()
            && can_skip_export_without_mapping(repo, idx, ctx.as_deref_mut())?
        {
            return Ok(());
        }
        let mapping = match cached_mapping {
            Some(mapping) => mapping,
            None => load_mapping_with_context(repo, idx, ctx.as_deref_mut())?,
        };
        if export_needed(repo, idx, &mapping, ctx.as_deref_mut())? {
            if let Some(ctx) = ctx.as_deref_mut() {
                ctx.invalidate_export_pending();
            }
            sync::export_with_context(repo, idx, signer, &mapping, ctx.as_deref_mut())?;
            if let Some(ctx) = ctx {
                ctx.invalidate_after_export();
            }
        } else if let Some(ctx) = ctx {
            ctx.set_mapping(idx, mapping);
        }
        Ok(())
    }

    fn finish_sync_with_context(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        mut ctx: Option<&mut BridgeContext>,
        unavailable_policy: GitUnavailablePolicy,
    ) -> Result<ExportSummary, CliError> {
        let colocated = match ctx.as_deref_mut() {
            Some(ctx) => ctx.is_colocated(repo),
            None => colocate::is_colocated(repo),
        };
        if !colocated {
            return Err(CliError::NotColocated);
        }
        let cached_mapping = ctx.as_deref_mut().and_then(|c| c.take_mapping(idx));
        let mapping = match cached_mapping {
            Some(mapping) => mapping,
            None => load_mapping_with_context(repo, idx, ctx.as_deref_mut())?,
        };
        if let Some(ctx) = ctx.as_deref_mut() {
            ctx.invalidate_export_pending();
        }
        let summary = sync::export_with_context_and_policy(
            repo,
            idx,
            signer,
            &mapping,
            ctx.as_deref_mut(),
            unavailable_policy,
        )?;
        if let Some(ctx) = ctx {
            ctx.invalidate_after_export();
        }
        Ok(summary)
    }

    fn refuse_git_in_progress(&self, repo: &Repo, force: bool) -> Result<(), CliError> {
        if force || !colocate::is_colocated(repo) {
            return Ok(());
        }
        let dot_git = colocate::validate_dot_git(repo.root())?;
        if let Some(operation) = index::in_progress(&dot_git)? {
            return Err(CliError::GitInProgress(operation));
        }
        Ok(())
    }

    fn has_git_in_progress(&self, repo: &Repo) -> Result<bool, CliError> {
        if !colocate::is_colocated(repo) {
            return Ok(false);
        }
        let git_dir = colocate::resolve_git_dirs(repo.root())?.git_dir;
        Ok(index::in_progress(&git_dir)?.is_some())
    }

    fn has_pending_export(&self, repo: &Repo) -> bool {
        sync::has_pending_export(repo)
    }

    fn has_pending_import(&self, repo: &Repo, idx: &OpIndex) -> Result<bool, CliError> {
        import::has_pending_import(repo, idx)
    }

    fn read_colocated_git_editor(&self, repo: &Repo) -> Option<String> {
        if !colocate::is_colocated(repo) {
            return None;
        }
        let Ok(FoundGitConfig::Ready(_, git_config)) = config::find_and_read_read_only(repo) else {
            return None;
        };
        let bytes = git_config.editor?;
        String::from_utf8(bytes).ok()
    }

    fn current_remote_branches(
        &self,
        repo: &Repo,
        store: &dyn ObjectStore,
        idx: &OpIndex,
    ) -> Result<BTreeMap<Vec<u8>, ObjectId>, CliError> {
        let Some(latest_sync_id) = idx.git_syncs().last() else {
            return Ok(BTreeMap::new());
        };
        let latest_sync =
            GitSyncRecord::decode(&store.get(latest_sync_id)?).map_err(KernelError::from)?;
        if !latest_sync
            .refs()
            .iter()
            .any(|(name, _)| drift::remote_branch_for_ref(name).is_some())
        {
            return Ok(BTreeMap::new());
        }
        Ok(mapping::load_read_only(repo, idx)?.remote_branches())
    }
}
