//! `pqvcs-cli-core`: shared foundation types, repository access, keys,
//! operation log, preferences, revset, protected composition, and core
//! working-copy data structures for the `ord` CLI.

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

pub mod diag;
pub(crate) mod diagnostic;
pub mod display;
pub mod env;
pub mod error;
pub mod executable;
pub mod head;
pub mod helpers;
pub mod keys;
pub mod ops;
mod ops_checkpoint;
mod ops_rebase;
pub mod prefs;
pub mod protected_compose;
pub mod repo;
mod repo_workspace;
pub mod stderr;
pub mod temp_name;
pub mod tree_path;
pub mod wc;
#[cfg(windows)]
pub mod windows_file_info;
#[cfg(windows)]
mod windows_owner;

#[cfg(any(test, debug_assertions))]
pub mod test_env {
    //! Thread-local environment overrides for isolated tests.

    pub use crate::env::{apply_to_command, EnvGuard};
}
#[cfg(any(test, debug_assertions))]
pub mod test_tmp;

pub use error::{CliDiagnostic, CliError};

/// Creates a Unix FIFO at `path` with the given `mkfifo -m` mode for test
/// fixtures.
#[cfg(all(unix, any(test, debug_assertions)))]
#[doc(hidden)]
#[allow(clippy::expect_used, clippy::panic)]
pub fn mkfifo_for_test(path: &std::path::Path, mode: &str) {
    let status = std::process::Command::new("mkfifo")
        .args(["-m", mode])
        .arg(path)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}
