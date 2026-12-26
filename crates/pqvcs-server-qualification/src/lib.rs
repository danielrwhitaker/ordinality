//! `pqvcs-server-qualification`: sans-I/O qualification inventories,
//! checkpoints, evidence gates, and handoff comparators for the M4 server.
//!
//! The crate depends only on `pqvcs-server-error` and has zero external
//! dependencies, allowing runner adapters to compile independently of
//! `pqvcs-server-core` and cryptographic backends.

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

pub mod conformance_index;
pub mod contract_vector_checkpoint;
pub mod decoder_corpus;
pub mod e5_test_inventory;
pub mod evidence_gate;
pub mod feature_qualification;
pub mod final_unresolved_register;
pub mod independent_acceptance;
pub mod m4_experiment2;
pub mod m5_handoff;
pub mod public_release_gate;
pub mod storage_performance;
#[doc(hidden)]
pub mod validation;
pub mod verifier_admission_checkpoint;
