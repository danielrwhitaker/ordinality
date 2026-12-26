//! Thin `pub use` facade over all CLI command-domain crates.

pub(crate) mod completions;

pub use pqvcs_cli_agent::commands::{agent, redo, undo, undo_revision, undo_run};
pub use pqvcs_cli_engine::commands::{
    open_index_read_only, open_index_write, BridgeContext, RunContext,
};
pub(crate) use pqvcs_cli_hosted::hosted;
pub(crate) use pqvcs_cli_inspect::commands::{bisect, evolog};
pub use pqvcs_cli_inspect::commands::{
    bugreport, config, diff, doctor, file, gc, key, log, op, orphan, provenance, range_diff, show,
    status, tag, verify, version, who,
};
pub(crate) use pqvcs_cli_mutate::commands::stash;
pub use pqvcs_cli_mutate::commands::{
    abandon, apply, branch, describe, duplicate, git, init, merge, rebase, resolve, restore,
    shelve, split, squash, switch, workspace,
};
pub use pqvcs_cli_proof::commands::save;
pub(crate) use pqvcs_cli_proof::commands::{proof_create, proof_protect, proof_show, proof_verify};
pub(crate) use pqvcs_cli_rehearse::commands::pr;
pub use pqvcs_cli_rehearse::commands::rehearse;
pub(crate) use pqvcs_cli_runtime::OutputBuffer;

use crate::error::CliError;
use crate::git::sync::ExportSummary;
use crate::keys::{KeyStoreProvider, SignerProvider};
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::scan::SnapshotReport;
use pqvcs_cli_bridge_api::GitUnavailablePolicy;

/// Returns whether `repo` has a colocated `.git` bridge active.
pub fn has_colocated_git(repo: &Repo) -> bool {
    crate::ensure_dead_run_closer_registered();
    pqvcs_cli_engine::commands::has_colocated_git(repo)
}

/// Post-command colocated Git export using a fresh [`BridgeContext`].
pub fn finish(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    crate::ensure_dead_run_closer_registered();
    pqvcs_cli_engine::commands::finish(repo, idx, signer)
}

/// Post-command colocated Git export reusing `ctx`.
pub fn finish_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: Option<&mut BridgeContext>,
) -> Result<(), CliError> {
    crate::ensure_dead_run_closer_registered();
    pqvcs_cli_engine::commands::finish_with_context(repo, idx, signer, ctx)
}

/// Post-sync colocated Git export reusing `ctx` with an explicit Git-unavailable policy.
pub fn finish_sync_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: Option<&mut BridgeContext>,
    git_policy: GitUnavailablePolicy,
) -> Result<ExportSummary, CliError> {
    crate::ensure_dead_run_closer_registered();
    pqvcs_cli_engine::commands::finish_sync_with_context(repo, idx, signer, ctx, git_policy)
}

/// Pre-snapshot recovery and colocated Git import run before scanning the
/// working copy, ensuring dead agent runs are closed via `pqvcs-cli-agent`.
pub fn prepare_before_snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &(impl KeyStoreProvider + ?Sized),
) -> Result<BridgeContext, CliError> {
    crate::ensure_dead_run_closer_registered();
    pqvcs_cli_engine::commands::prepare_before_snapshot(repo, idx, signer, key_store)
}

/// Pre-command preparation (recovery, dead-run cleanup, Git import, snapshot).
pub fn prepare(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &(impl KeyStoreProvider + ?Sized),
    include: &[Vec<u8>],
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    crate::ensure_dead_run_closer_registered();
    pqvcs_cli_engine::commands::prepare(repo, idx, signer, key_store, include)
}

#[cfg(test)]
pub(crate) fn prepare_for_status(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &(impl KeyStoreProvider + ?Sized),
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    crate::ensure_dead_run_closer_registered();
    pqvcs_cli_engine::commands::prepare_for_status(repo, idx, signer, key_store)
}

#[cfg(test)]
use pqvcs_kernel::encoding::Canonical;
#[cfg(test)]
use pqvcs_kernel::hash::ObjectId;
#[cfg(test)]
use pqvcs_kernel::store::ObjectStore;
#[cfg(test)]
use pqvcs_kernel::KernelError;
#[cfg(test)]
use std::fs;
#[cfg(test)]
use std::path::{Path, PathBuf};
#[cfg(test)]
fn load_object<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

#[cfg(test)]
mod tests;
