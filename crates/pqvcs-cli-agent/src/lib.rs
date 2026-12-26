//! `pqvcs-cli-agent`: `ord agent`, `ord undo --run`, and OS signal handling.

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
        clippy::unimplemented
    )
)]
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod commands;
mod signal;

pub(crate) use pqvcs_cli_core::display;
pub(crate) use pqvcs_cli_core::error;
pub(crate) use pqvcs_cli_core::executable;
pub(crate) use pqvcs_cli_core::head;
pub(crate) use pqvcs_cli_core::helpers;
pub(crate) use pqvcs_cli_core::keys;
pub(crate) use pqvcs_cli_core::ops;
pub(crate) use pqvcs_cli_core::prefs;
pub(crate) use pqvcs_cli_core::repo;
pub(crate) use pqvcs_cli_engine::revset;
pub(crate) use pqvcs_cli_engine::wc;
pub(crate) use pqvcs_cli_git::git;
pub(crate) use pqvcs_cli_runtime::json;
pub(crate) use pqvcs_cli_runtime::op_resolve;
pub(crate) use pqvcs_cli_runtime::term;
