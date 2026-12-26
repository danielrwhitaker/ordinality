//! Thin `pub use` facade over all CLI command-domain crates.

pub(crate) mod completions;

pub use pqvcs_cli_agent::commands::{agent, undo_run};
pub(crate) use pqvcs_cli_engine::commands::pr;
pub use pqvcs_cli_engine::commands::{
    finish, finish_sync_with_context, finish_with_context, has_colocated_git, open_index_read_only,
    open_index_write, save, undo, undo_revision, BridgeContext, RunContext,
};
pub(crate) use pqvcs_cli_hosted::hosted;
pub(crate) use pqvcs_cli_inspect::commands::{bisect, evolog};
pub use pqvcs_cli_inspect::commands::{
    bugreport, config, diff, doctor, file, gc, key, log, op, orphan, provenance, range_diff, show,
    status, tag, verify, version, who,
};
pub(crate) use pqvcs_cli_mutate::commands::stash;
pub use pqvcs_cli_mutate::commands::{
    abandon, apply, branch, describe, duplicate, git, init, merge, rebase, redo, resolve, restore,
    shelve, split, squash, switch, workspace,
};
pub(crate) use pqvcs_cli_proof::commands::{proof_create, proof_protect, proof_show, proof_verify};
pub use pqvcs_cli_rehearse::commands::rehearse;
pub(crate) use pqvcs_cli_runtime::OutputBuffer;

use crate::error::CliError;
use crate::keys::{KeyStoreProvider, SignerProvider};
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::scan::SnapshotReport;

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
