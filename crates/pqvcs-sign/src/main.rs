//! The `pqvcs-sign` binary: parses arguments via two-stage lazy `clap`
//! dispatch and maps each command's result to an exit status: 0 success, 1 any
//! failed operation, 2 usage errors, which `clap` reports itself (Requirement
//! 9.9).

// No panics on input data (Requirements 1.5, 16.2). Tests may unwrap and index.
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

fn main() -> std::process::ExitCode {
    pqvcs_sign::run_binary()
}
