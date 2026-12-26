//! Agent and run-undo command handlers.

pub mod agent;
pub mod redo;
pub mod undo;
pub mod undo_revision;
pub mod undo_run;
pub(crate) mod undo_selective;

pub(crate) use pqvcs_cli_engine::commands::diff_core as diff;
pub(crate) use pqvcs_cli_engine::commands::log_helpers as log;
pub(crate) use pqvcs_cli_engine::commands::{
    bisect, dry_run, file_diff, file_search, finish, finish_with_context, has_colocated_git,
    integrate, log_helpers, open_index_read_only, open_index_write, prepare, prepare_for_recovery,
    save_helpers as save, undo_engine, BridgeContext, RunContext,
};

/// Non-generic adapter for [`pqvcs_cli_engine::commands::register_dead_run_closer`].
pub fn close_dead_runs_hook(
    repo: &crate::repo::Repo,
    idx: &mut crate::ops::OpIndex,
    key_store: &dyn crate::keys::KeyStoreProvider,
    signer: &dyn crate::keys::SignerProvider,
) -> Result<(), crate::error::CliError> {
    agent::close_dead_runs_verified(repo, idx, key_store, signer)
}
