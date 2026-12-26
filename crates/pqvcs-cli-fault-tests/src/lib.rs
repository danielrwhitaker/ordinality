//! Test-only workspace crate hosting `fault_integration` for `pqvcs-cli-wc`
//! and `pqvcs-cli-git` without pulling the full `pqvcs-cli` command graph into
//! fault-injection Clippy passes.

#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
