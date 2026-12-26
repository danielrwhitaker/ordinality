//! Colocated Git export completion hooks for writing commands, routed through
//! `pqvcs-cli-bridge-api`.

use pqvcs_cli_bridge_api::{BridgeContext, ExportSummary, GitUnavailablePolicy};
use pqvcs_cli_core::keys::SignerProvider;

use super::DynSignerAdapter;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;

/// Whether the Bridge runs for this Repository (Requirement 4.8).
pub fn has_colocated_git(repo: &Repo) -> bool {
    pqvcs_cli_bridge_api::is_colocated(repo, None)
}

/// Completes a successful writing command while its repository lock is held:
/// export to colocated Git when the View, skip-worktree marks, or exportable
/// revision set requires it. Read-only commands never call this hook.
pub fn finish(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    finish_with_context(repo, idx, signer, None)
}

/// Same as [`finish`], reusing cached `Mapping`, `WcState`, and
/// `bridge_marked` state from `ctx` when still valid.
pub fn finish_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: Option<&mut BridgeContext>,
) -> Result<(), CliError> {
    pqvcs_cli_bridge_api::finish_with_context(repo, idx, &DynSignerAdapter(signer), ctx)
}

/// Runs an explicit Git export for `ord git sync`, bypassing the fast-path
/// View/mapping gate so deferred ref updates retry once a blocking Git
/// operation finishes, reusing cached [`BridgeContext`] state when valid.
pub fn finish_sync_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: Option<&mut BridgeContext>,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<ExportSummary, CliError> {
    pqvcs_cli_bridge_api::finish_sync_with_context(
        repo,
        idx,
        &DynSignerAdapter(signer),
        ctx,
        unavailable_policy,
    )
}
