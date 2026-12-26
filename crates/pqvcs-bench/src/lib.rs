//! `pqvcs-bench`: the Experiment 1 benchmark harness (task 14).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
#![forbid(unsafe_code)]
pub mod chunking;
pub mod compare;
pub mod output;
pub mod prng;
pub mod runner;
pub mod stats;
pub mod workload;

impl From<pqvcs_kernel::PrimitiveError> for runner::BenchError {
    fn from(e: pqvcs_kernel::PrimitiveError) -> Self {
        Self::Kernel(e.into())
    }
}
