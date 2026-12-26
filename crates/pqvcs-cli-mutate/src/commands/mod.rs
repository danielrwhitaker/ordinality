//! Mutating command handlers (`abandon`, `apply`, `describe`, `duplicate`,
//! `init`, `merge`, `rebase`, `redo`, `resolve`, `restore`, `split`, `squash`).

pub mod abandon;
pub mod apply;
pub mod branch;
pub mod describe;
pub mod duplicate;
pub mod git;
pub(crate) mod git_notices;
pub mod init;
pub mod merge;
pub mod rebase;
pub(crate) mod reshape;
pub mod resolve;
pub mod restore;
pub mod shelve;
pub mod split;
pub mod squash;
pub mod stash;
pub mod switch;
pub mod workspace;

pub(crate) use pqvcs_cli_engine::commands::agent_scope as agent;
pub(crate) use pqvcs_cli_engine::commands::diff_core as diff;
pub(crate) use pqvcs_cli_engine::commands::log_helpers as log;
pub(crate) use pqvcs_cli_engine::commands::{
    bisect, dry_run, editor, file_diff, finish_sync_with_context, finish_with_context,
    has_colocated_git, integrate, mergetool, open_index_read_only, open_index_write, prepare,
    prepare_before_snapshot, prepare_for_recovery, prepare_sync, save_helpers as save,
    shelve_store, undo_helpers as undo, BridgeContext, RunContext,
};
