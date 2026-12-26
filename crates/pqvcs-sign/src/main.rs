//! The `pqvcs-sign` binary: parses arguments via two-stage lazy `clap`
//! dispatch and maps each command's result to an exit status: 0 success, 1 any
//! failed operation, 2 usage errors, which `clap` reports itself (Requirement
//! 9.9).

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    pqvcs_sign::run_binary()
}
