//! `pqvcs-kernel-primitives`: the primitive subset of the M1 trust kernel.
//!
//! Contains canonical encoding, object IDs, post-quantum signatures, signed
//! records, pure delegation and warrant verification, JSON helpers, atomic
//! file rename, regular-file opening, monotonic/wall clocks, and artifact
//! verification — without VCS storage, chunking, log, or Git dependencies.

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

pub mod artifact;
pub mod atomic_rename;
pub mod clock;
pub mod crypto;
pub mod delegation;
pub mod encoding;
pub mod error;
pub mod hash;
pub mod json;
pub mod merkle;
pub mod record;
pub mod regular_file;

pub use delegation::KeyState;
pub use error::{
    ArtifactError, DecodeError, DelegationError, PrimitiveError, ProofError, SigError,
};
