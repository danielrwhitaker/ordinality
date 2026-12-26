//! In-process CLI execution with captured stdout/stderr sinks.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use clap::error::ErrorKind;
use clap::CommandFactory;

use super::{
    color, dispatch, expand_cli_aliases_from, finish_exit_code, help_topic_text, json_command,
    match_fast_path, run_fast_path, run_with_sinks, write_cli_error, Cli, Command,
};
use crate::commands::proof_show::ProofCommand;
use crate::commands::{OutputBuffer, RunContext};
use crate::term::{ColorChoice, Presentation, Verbosity};
use pqvcs_cli_core::helpers;

/// Captured result of executing the `ord` CLI in-process via [`run_in_process`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InProcessOutput {
    /// Process-equivalent exit code (0 success, 1 failure, 2 usage error, etc.).
    pub exit_code: i32,
    /// Captured standard output bytes.
    pub stdout: Vec<u8>,
    /// Captured standard error bytes.
    pub stderr: Vec<u8>,
}

/// Parses `args` (excluding `argv[0]`) and executes the `ord` CLI in-process
/// starting from `caller_cwd`, capturing stdout and stderr without mutating
/// the process working directory or process-wide environment.
pub fn run_in_process<I, S>(caller_cwd: &Path, args: I) -> InProcessOutput
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    crate::ensure_dead_run_closer_registered();
    let stdout_buf = OutputBuffer::new();
    let stderr_buf = OutputBuffer::new();
    let _stderr_guard = pqvcs_cli_core::stderr::bind(stderr_buf.shared_buffer());
    let base_ctx = match RunContext::resolve_from(caller_cwd, &[], None) {
        Ok(ctx) => ctx.with_output_buffers(stdout_buf.clone(), stderr_buf.clone()),
        Err(e) => {
            let msg = format!("{}\n", e.diagnostic().render_terminal());
            return InProcessOutput {
                exit_code: 1,
                stdout: Vec::new(),
                stderr: msg.into_bytes(),
            };
        }
    };

    let mut raw_args: Vec<OsString> = vec![OsString::from("ord")];
    raw_args.extend(args.into_iter().map(|a| a.as_ref().to_os_string()));

    if let Some(rest) = raw_args.get(1..) {
        if let Some(topic_text) = help_topic_text(rest) {
            let _ = base_ctx.write_stdout(topic_text);
            return InProcessOutput {
                exit_code: 0,
                stdout: stdout_buf.take_bytes(),
                stderr: stderr_buf.take_bytes(),
            };
        }
        if let Some(fast) = match_fast_path(rest) {
            let is_json = fast.is_json();
            let presentation = Presentation::resolve_with_tty_probes(
                ColorChoice::Auto,
                false,
                None,
                is_json,
                Verbosity::Normal,
                || base_ctx.stdout_is_terminal(),
                || base_ctx.stderr_is_terminal(),
            );
            let _stderr_color_guard = helpers::set_stderr_color_guard(presentation.stderr_color);
            let result = run_fast_path(
                &fast,
                Some(caller_cwd),
                Some((stdout_buf.clone(), stderr_buf.clone())),
                presentation,
            );
            let finish_ctx = base_ctx.with_presentation(presentation);
            let code = finish_exit_code(result, fast.json_command(), false, &finish_ctx);
            return InProcessOutput {
                exit_code: i32::from(code),
                stdout: stdout_buf.take_bytes(),
                stderr: stderr_buf.take_bytes(),
            };
        }
    }

    let (early_color, early_json) = color::scan_color_and_json(&raw_args);
    let expanded_args = match expand_cli_aliases_from(Some(caller_cwd), raw_args) {
        Ok(args) => args,
        Err(e) => {
            let presentation = Presentation::resolve_with_tty_probes(
                early_color,
                false,
                None,
                early_json,
                Verbosity::Normal,
                || base_ctx.stdout_is_terminal(),
                || base_ctx.stderr_is_terminal(),
            );
            write_cli_error(&base_ctx.with_presentation(presentation), &e);
            return InProcessOutput {
                exit_code: 1,
                stdout: stdout_buf.take_bytes(),
                stderr: stderr_buf.take_bytes(),
            };
        }
    };

    let cli = match dispatch::parse_cli_from(&expanded_args) {
        Ok(cli) => cli,
        Err(err) => {
            let exit_code = err.exit_code();
            let rendered = err.to_string();
            if exit_code == 0 {
                let _ = base_ctx.write_stdout(&rendered);
            } else {
                base_ctx.write_stderr(&rendered);
            }
            return InProcessOutput {
                exit_code,
                stdout: stdout_buf.take_bytes(),
                stderr: stderr_buf.take_bytes(),
            };
        }
    };

    let is_proof_verify = matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)));
    let json_cmd = json_command(&cli);
    if cli.global.quiet && json_cmd.is_some() {
        let mut cmd = Cli::command();
        let err = cmd.error(
            ErrorKind::ArgumentConflict,
            "--json can't be combined with --quiet",
        );
        base_ctx.write_stderr(&err.to_string());
        return InProcessOutput {
            exit_code: err.exit_code(),
            stdout: stdout_buf.take_bytes(),
            stderr: stderr_buf.take_bytes(),
        };
    }
    let verbosity =
        Verbosity::from_flags(cli.global.quiet && json_cmd.is_none(), cli.global.verbose);
    let presentation = Presentation::resolve_with_tty_probes(
        cli.global.color,
        cli.global.no_pager,
        cli.global.time,
        json_cmd.is_some(),
        verbosity,
        || base_ctx.stdout_is_terminal(),
        || base_ctx.stderr_is_terminal(),
    );
    let _stderr_color_guard = helpers::set_stderr_color_guard(presentation.stderr_color);
    let result = run_with_sinks(
        &cli,
        Some(caller_cwd),
        Some((stdout_buf.clone(), stderr_buf.clone())),
        presentation,
    );
    let finish_ctx = base_ctx.with_presentation(presentation);
    let code = finish_exit_code(result, json_cmd, is_proof_verify, &finish_ctx);
    InProcessOutput {
        exit_code: i32::from(code),
        stdout: stdout_buf.take_bytes(),
        stderr: stderr_buf.take_bytes(),
    }
}
