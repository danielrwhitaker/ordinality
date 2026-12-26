//! `pqvcs-cli`: the `ord` command, M2's local daily driver.
//!
//! Thin dispatch and `pub use` facade over the parallel CLI domain crates:
//! `pqvcs-cli-runtime`, `pqvcs-cli-hosted`, `pqvcs-cli-engine`,
//! `pqvcs-cli-proof`, `pqvcs-cli-rehearse`, `pqvcs-cli-agent`,
//! `pqvcs-cli-inspect`, and `pqvcs-cli-mutate`.

// No panics on input data (Requirements 1.2, 18.2). Tests may unwrap and index.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::print_stdout
    )
)]
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

mod cli;
pub mod commands;

pub use pqvcs_cli_core::diag;
pub use pqvcs_cli_core::display;
pub use pqvcs_cli_core::error;
pub use pqvcs_cli_core::head;
pub use pqvcs_cli_core::keys;
pub use pqvcs_cli_core::ops;
pub use pqvcs_cli_core::prefs;
pub use pqvcs_cli_core::repo;
#[cfg(any(test, debug_assertions))]
pub use pqvcs_cli_core::test_env;
#[cfg(any(test, debug_assertions))]
pub use pqvcs_cli_core::test_tmp;
pub use pqvcs_cli_core::{CliDiagnostic, CliError};

pub use pqvcs_cli_git::git;
pub use pqvcs_cli_git::BridgeContextGitExt;

pub use pqvcs_cli_runtime::json;
pub use pqvcs_cli_runtime::term;
pub use pqvcs_cli_runtime::trust;

pub use pqvcs_cli_engine::revset;
pub use pqvcs_cli_engine::wc;
pub use pqvcs_cli_proof::proof;

pub use cli::{run_binary, run_in_process, InProcessOutput};

/// Registers the `pqvcs-cli-git` bridge provider and the `pqvcs-cli-agent`
/// dead-run cleanup callback.
#[doc(hidden)]
pub fn register_runtime_hooks() {
    pqvcs_cli_git::register_bridge_provider();
    pqvcs_cli_engine::commands::register_dead_run_closer(
        pqvcs_cli_agent::commands::close_dead_runs_hook,
    );
}

pub(crate) fn ensure_dead_run_closer_registered() {
    register_runtime_hooks();
}
