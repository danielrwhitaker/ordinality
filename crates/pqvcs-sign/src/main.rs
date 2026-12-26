//! The `pqvcs-sign` binary: parses arguments and maps each command's result to
//! an exit status: 0 success, 1 any failed operation, 2 usage errors, which
//! `clap` reports itself (Requirement 9.9).

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    pqvcs_sign::cli_dispatch::run_main()
}
