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

use std::ffi::OsString;
use std::process::ExitCode;

use pqvcs_sign::cli::{self, Command};
use pqvcs_sign::output::{self, OutputMode};
use pqvcs_sign::{errln, git_signer, json, keys, setup_ci, sign, verify, version, ToolError};

fn run(command: &Command, mode: OutputMode) -> Result<(), ToolError> {
    match command {
        Command::Sign(a) => sign::sign_with_mode(a, mode),
        Command::Verify(a) => verify::verify_with_mode(a, mode),
        Command::Inspect(a) => verify::inspect_with_mode(a, mode),
        Command::Key(a) => keys::key_with_mode(a, mode),
        Command::SetupCi(a) => setup_ci::setup_ci_with_mode(a, mode),
        Command::Keygen(a) => setup_ci::keygen_with_mode(a, mode),
        Command::GitSigner(a) => git_signer::git_signer_with_mode(a, mode),
    }
}

fn finish_exit(
    result: Result<(), ToolError>,
    command_name: &'static str,
    mode: OutputMode,
    is_verify: bool,
) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // Whoever read the output stopped reading (`| head`): a clean exit.
        Err(e) if output::is_closed_stdout(&e) => ExitCode::SUCCESS,
        Err(e) if mode.is_json() => {
            json::write_error_stream(command_name, &e);
            ExitCode::FAILURE
        }
        // Batch verification already printed one `NOT VERIFIED <file>: <reason>`
        // line per failed input; print only the summary line without repeating
        // `NOT VERIFIED:`.
        Err(e @ ToolError::BatchVerify { .. }) => {
            errln!("{e}");
            ExitCode::FAILURE
        }
        // Requirement 9.8: one typed reason on standard error for single-file
        // verification failures; pre-verification setup errors fall through to
        // the `pqvcs-sign:` prefix.
        Err(e) if is_verify && !e.is_verify_setup_error() => {
            errln!("NOT VERIFIED: {e}");
            ExitCode::FAILURE
        }
        Err(e) => {
            errln!("pqvcs-sign: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    if let Some(mode) = cli::match_fast_path(args.get(1..).unwrap_or_default()) {
        return finish_exit(version::version_with_mode(mode), "version", mode, false);
    }

    let parsed = match cli::parse_cli_from(&args) {
        Ok(cli) => cli,
        Err(err) => err.exit(),
    };
    let mode = parsed.output_mode();
    let (command_name, result) = match &parsed.command {
        Some(command) => (command.name(), run(command, mode)),
        None => ("version", version::version_with_mode(mode)),
    };
    let is_verify = matches!(parsed.command, Some(Command::Verify(_)));
    finish_exit(result, command_name, mode, is_verify)
}
