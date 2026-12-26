//! `pqvcs-sign`: the signing on-ramp's command-line tool.
//!
//! One public function per command, so tests can call them; `main.rs` parses
//! the arguments with `clap` and maps results to exit codes. Every hash, key
//! and signature operation goes through `pqvcs-kernel` (Requirement 1.1).

// No panics on input data (Requirements 1.5, 16.2). Tests may unwrap and index.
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
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[macro_use]
pub mod output;
pub(crate) mod base64;
#[doc(hidden)]
pub mod cli;
pub mod display;
pub mod error;
pub mod git_signer;
pub(crate) mod https;
pub mod json;
pub(crate) mod json_parse;
pub mod keys;
pub(crate) mod oidc;
pub(crate) mod oidc_jwks;
mod regular_file;
pub(crate) mod revocation;
pub(crate) mod rfc3161;
pub mod setup_ci;
pub mod sign;
pub(crate) mod sign_plan;
pub mod tlog;
pub mod verify;
pub(crate) mod verify_output;
pub mod version;

pub use error::ToolError;
