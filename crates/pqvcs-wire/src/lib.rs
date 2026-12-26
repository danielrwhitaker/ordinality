//! `pqvcs-wire`: sans-I/O portable wire, policy, and enrollment codecs shared
//! between client (`pqvcs-cli`) and server crates.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::wildcard_imports
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub use crate::digest::sha384;
pub use crate::proof_types::{EvidenceKind, SignatureVerificationRefusal};
pub use pqvcs_server_error::error;

pub mod capsule;
pub mod config;
pub mod digest;
pub mod hosted_bundle;
pub mod hosted_enrollment;
pub mod hosted_policy;
pub mod hosted_witness;
pub mod id;
pub mod merge;
pub mod path;
pub mod policy;
mod proof_types;
pub mod rec_codec;
pub mod roster_transition;
pub mod signer_roster;
pub mod time;
pub mod wire;
