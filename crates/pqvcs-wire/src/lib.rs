//! `pqvcs-wire`: sans-I/O portable wire, policy, enrollment, and proof-carrying
//! change codecs and verifiers shared between client (`pqvcs-cli`) and server
//! (`pqvcs-server-core`) crates.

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

pub use pqvcs_server_error::error;

pub mod capsule;
pub mod change_proof;
pub mod config;
pub mod hosted_enrollment;
pub mod hosted_policy;
pub mod hosted_witness;
pub mod id;
pub mod merge;
pub mod offline_bundle;
pub mod path;
pub mod policy;
pub mod proof_composition;
pub mod protected_proof;
pub mod rec_codec;
pub mod roster_transition;
pub mod signer_roster;
pub mod wire;
pub mod witness_intake_reconciliation;
