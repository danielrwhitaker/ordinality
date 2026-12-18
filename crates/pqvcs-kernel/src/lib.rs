//! `pqvcs-kernel`: the M1 trust kernel.
//!
//! Every hashed or signed format that later milestones write, plus the checks
//! that let anyone verify them offline. The library never touches the network.

// No panics on untrusted input (Requirement 14.2). Tests may unwrap and index.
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
// The only permitted unsafe code is the feature-gated aws-lc-sys FFI module,
// which opts in locally.
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[cfg(all(not(debug_assertions), feature = "test-utils"))]
compile_error!(
    "pqvcs-kernel feature `test-utils` is test-only and must not be enabled in release builds"
);

pub mod artifact;
pub mod chunk;
pub mod clock;
pub mod crypto;
pub mod encoding;
pub mod error;
pub mod git;
pub mod hash;
pub mod history;
pub mod identity;
pub mod json;
pub mod log;
pub mod merkle;
pub mod object;
pub mod record;
pub mod regular_file;
pub mod root;
pub mod store;
pub mod verify;

pub use error::{ArtifactError, DecodeError, DelegationError, KernelError, ProofError, SigError};
