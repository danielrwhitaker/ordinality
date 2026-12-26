//! `pqvcs-kernel-test-support`: dev-only shared helpers for `pqvcs-kernel`
//! integration tests.

#![forbid(unsafe_code)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-kernel-test-support is dev-only and must never be compiled into a release build"
);

pub mod cases;
pub mod fixtures;
pub mod reference;
pub mod strategies;
mod support;
pub mod test_dir;
pub mod test_root;
pub mod unit_test_dir;
pub mod unit_test_helpers;
pub mod vector_file;

pub use support::{der, golden, spec_git, spec_records};
