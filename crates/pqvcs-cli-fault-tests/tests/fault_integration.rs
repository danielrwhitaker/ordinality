//! Fault-injection integration tests for `pqvcs-cli-wc`, `pqvcs-cli-git`,
//! and `ord-fault`.
//!
//! Built only when the `fault-injection` feature is enabled.

mod backend_prop_git_crash;
mod common;
mod export_fault_env;
mod prop_checkout_safety;
