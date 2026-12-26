//! `pqvcs-cli-engine`: lean shared cross-command engine primitives decoupled
//! from `pqvcs-cli-git` via `pqvcs-cli-bridge-api`.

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
pub mod diff_search;
pub mod revset;
pub mod wc;

pub(crate) use pqvcs_cli_core::display;
pub(crate) use pqvcs_cli_core::env;
pub(crate) use pqvcs_cli_core::error;
pub(crate) use pqvcs_cli_core::executable;
pub(crate) use pqvcs_cli_core::head;
pub(crate) use pqvcs_cli_core::helpers;
pub(crate) use pqvcs_cli_core::keys;
pub(crate) use pqvcs_cli_core::ops;
pub(crate) use pqvcs_cli_core::prefs;
pub(crate) use pqvcs_cli_core::repo;
pub(crate) use pqvcs_cli_core::tree_path;
pub(crate) use pqvcs_cli_runtime::json;
pub(crate) use pqvcs_cli_runtime::term;
pub(crate) use pqvcs_cli_runtime::trust;

#[cfg(test)]
pub(crate) use pqvcs_cli_core::test_env;
