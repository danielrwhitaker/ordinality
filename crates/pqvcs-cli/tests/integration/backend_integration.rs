//! Signature-backend integration tests for `pqvcs-cli`.
//!
//! Runs in both default workspace tests and the `--no-default-features`
//! interim-backend qualification lane.

#[path = "cli_agent.rs"]
mod backend_agent;
mod backend_prop_agent;
mod backend_prop_no_panic;
mod backend_verify;
mod cli_backend_smoke;
// This crate uses a subset of `common`; `cli_integration` checks the full module.
#[allow(dead_code)]
#[path = "../common/mod.rs"]
mod common;
