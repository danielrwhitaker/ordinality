//! Internal CLI entry-point dispatch for `pqvcs-sign`.

// No panics on input data (Requirements 1.5, 16.2). Tests may unwrap and index.

use std::ffi::{OsStr, OsString};
use std::process::ExitCode;

use crate::git_signer::{self, GitSignerArgs};
use crate::json;
use crate::keys::{self, KeyArgs};
use crate::output::{self, OutputMode};
use crate::setup_ci::{self, KeygenArgs, SetupCiArgs};
use crate::sign::{self, SignArgs};
use crate::verify::{self, InspectArgs, VerifyArgs};
use crate::{version, ToolError};
use clap::error::ErrorKind;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};

/// Global `--color` flag value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
enum ColorChoice {
    /// Enable ANSI color automatically on interactive terminals unless disabled by environment.
    #[default]
    Auto,
    /// Always emit ANSI color for human-readable output (still forced off for JSON output).
    Always,
    /// Never emit ANSI color.
    Never,
}

/// Signs release files and CI artifacts with post-quantum signatures, and
/// verifies them against Key_IDs a project publishes.
///
/// Early developer preview: supports software keys, OS keychain, PKCS#11 HSM,
/// and cloud KMS signers, online HTTPS or offline OIDC JWKS verification,
/// optional transparency log inclusion proofs (`--tlog-url` / `--tlog-key`),
/// and RFC 3161 TSA verification; makes no FIPS or CNSA 2.0 certification
/// claims.
#[derive(Debug, Parser)]
#[command(
    name = "pqvcs-sign",
    disable_version_flag = true,
    arg_required_else_help = true
)]
#[doc(hidden)]
pub struct Cli {
    /// Print the version, the build kind and the composite algorithm ID.
    #[arg(short = 'V', long)]
    version: bool,
    /// Write one minified JSON envelope (`ordinality.sign.v1`) instead of human prose.
    #[arg(long, global = true, conflicts_with = "quiet")]
    json: bool,
    /// Suppress standard output on success.
    #[arg(short = 'q', long, global = true, conflicts_with = "json")]
    quiet: bool,
    /// When to emit ANSI color in human-readable output.
    #[arg(
        long = "color",
        value_enum,
        default_value_t = ColorChoice::Auto,
        value_name = "WHEN",
        global = true
    )]
    _color: ColorChoice,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Sign files: writes <file>.pqsig for each one.
    Sign(SignArgs),
    /// Verify files against Key_IDs the project publishes.
    Verify(Box<VerifyArgs>),
    /// Show what a .pqsig file says, without verifying anything.
    Inspect(InspectArgs),
    /// Show the Key_ID and profile this computer would sign with (creates a laptop key if missing outside CI).
    Key(KeyArgs),
    /// Create a CI signing key and save it as a GitHub Actions secret (or print it to stdout with --print-secret).
    SetupCi(SetupCiArgs),
    /// Generate a new local or CI signing key and write it to a new file.
    Keygen(KeygenArgs),
    /// Git gpg.program adapter for signing and verifying commits and tags.
    GitSigner(GitSignerArgs),
}

impl Command {
    fn name(&self) -> &'static str {
        match self {
            Self::Sign(_) => "sign",
            Self::Verify(_) => "verify",
            Self::Inspect(_) => "inspect",
            Self::Key(_) => "key",
            Self::SetupCi(_) => "setup-ci",
            Self::Keygen(_) => "keygen",
            Self::GitSigner(_) => "git-signer",
        }
    }
}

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

fn is_version_flag(arg: &OsStr) -> bool {
    arg == OsStr::new("--version") || arg == OsStr::new("-V")
}

fn is_quiet_flag(arg: &OsStr) -> bool {
    arg == OsStr::new("-q") || arg == OsStr::new("--quiet")
}

#[doc(hidden)]
pub fn match_fast_path(args: &[OsString]) -> Option<OutputMode> {
    match args {
        [a] if is_version_flag(a.as_os_str()) => Some(OutputMode::Human),
        [a, b]
            if (is_version_flag(a.as_os_str()) && b.as_os_str() == OsStr::new("--json"))
                || (a.as_os_str() == OsStr::new("--json") && is_version_flag(b.as_os_str())) =>
        {
            Some(OutputMode::Json)
        }
        [a, b]
            if (is_version_flag(a.as_os_str()) && is_quiet_flag(b.as_os_str()))
                || (is_quiet_flag(a.as_os_str()) && is_version_flag(b.as_os_str())) =>
        {
            Some(OutputMode::Quiet)
        }
        _ => None,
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

#[doc(hidden)]
pub fn run_main() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).take(3).collect();
    if let Some(mode) = match_fast_path(&raw_args) {
        return finish_exit(version::version_with_mode(mode), "version", mode, false);
    }

    let mut cmd = Cli::command();
    let matches = match cmd.try_get_matches_from_mut(std::env::args_os()) {
        Ok(matches) => matches,
        Err(err) => err.exit(),
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(err) => err.format(&mut cmd).exit(),
    };
    if cli.json && cli.quiet {
        cmd.error(
            ErrorKind::ArgumentConflict,
            "--json can't be combined with --quiet",
        )
        .exit();
    }
    if matches!(cli.command, Some(Command::SetupCi(ref a)) if a.print_secret)
        && (cli.json || cli.quiet)
    {
        cmd.error(
            ErrorKind::ArgumentConflict,
            "--print-secret can't be combined with --json or --quiet",
        )
        .exit();
    }
    let mode = if cli.json {
        OutputMode::Json
    } else if cli.quiet {
        OutputMode::Quiet
    } else {
        OutputMode::Human
    };
    let (command_name, result) = match (&cli.command, cli.version) {
        (None, true) => ("version", version::version_with_mode(mode)),
        (Some(command), false) => (command.name(), run(command, mode)),
        // Both exit with status 2.
        (Some(_), true) => cmd
            .error(
                ErrorKind::ArgumentConflict,
                "--version can't be combined with a command",
            )
            .exit(),
        (None, false) => cmd
            .error(ErrorKind::MissingSubcommand, "a command is required")
            .exit(),
    };
    let is_verify = matches!(cli.command, Some(Command::Verify(_)));
    finish_exit(result, command_name, mode, is_verify)
}
