//! The `pqvcs-sign` binary: parses arguments and maps each command's result to
//! an exit status: 0 success, 1 any failed operation, 2 usage errors, which
//! `clap` reports itself (Requirement 9.9).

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

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use pqvcs_sign::git_signer::{self, GitSignerArgs};
use pqvcs_sign::json;
use pqvcs_sign::keys::{self, KeyArgs, ProfileArg};
use pqvcs_sign::output::{self, OutputMode};
use pqvcs_sign::setup_ci::{self, KeygenArgs, SetupCiArgs};
use pqvcs_sign::sign::{self, SignArgs};
use pqvcs_sign::verify::{self, InspectArgs, VerifyArgs};
use pqvcs_sign::{errln, version, ToolError};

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
struct Cli {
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

/// Maximum number of CLI tokens (after `argv[0]`) that a fast-path
/// invocation can contain: `key`, one of `--json`/`-q`/`--quiet`,
/// `--key-file <F>`, and `--profile <P>` (6 tokens total).
const MAX_FAST_PATH_ARGS: usize = 6;

#[derive(Debug, PartialEq, Eq)]
enum FastPath {
    Version(OutputMode),
    Key {
        mode: OutputMode,
        key_file: Option<PathBuf>,
        profile: Option<ProfileArg>,
    },
}

fn is_version_flag(arg: &OsStr) -> bool {
    arg == OsStr::new("--version") || arg == OsStr::new("-V")
}

fn is_quiet_flag(arg: &OsStr) -> bool {
    arg == OsStr::new("-q") || arg == OsStr::new("--quiet")
}

fn parse_profile_arg(val: &str) -> Option<ProfileArg> {
    match val {
        "default" => Some(ProfileArg::Default),
        "strict" => Some(ProfileArg::Strict),
        _ => None,
    }
}

fn match_version_fast_path(args: &[OsString]) -> Option<OutputMode> {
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

fn match_key_fast_path(args: &[OsString]) -> Option<FastPath> {
    let mut iter = args.iter();
    let mut seen_key = false;
    let mut seen_json = false;
    let mut seen_quiet = false;
    let mut key_file: Option<PathBuf> = None;
    let mut profile: Option<ProfileArg> = None;

    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        if !seen_key {
            match arg {
                "key" => seen_key = true,
                "--json" => {
                    if seen_json || seen_quiet {
                        return None;
                    }
                    seen_json = true;
                }
                "-q" | "--quiet" => {
                    if seen_quiet || seen_json {
                        return None;
                    }
                    seen_quiet = true;
                }
                _ => return None,
            }
            continue;
        }

        match arg {
            "--json" => {
                if seen_json || seen_quiet {
                    return None;
                }
                seen_json = true;
            }
            "-q" | "--quiet" => {
                if seen_quiet || seen_json {
                    return None;
                }
                seen_quiet = true;
            }
            "--key-file" => {
                if key_file.is_some() {
                    return None;
                }
                let val = iter.next()?.to_str()?;
                if val.is_empty() || val.starts_with('-') {
                    return None;
                }
                key_file = Some(PathBuf::from(val));
            }
            "--profile" => {
                if profile.is_some() {
                    return None;
                }
                let val = iter.next()?.to_str()?;
                profile = Some(parse_profile_arg(val)?);
            }
            _ => {
                if let Some(val) = arg.strip_prefix("--key-file=") {
                    if key_file.is_some() || val.is_empty() || val.starts_with('-') {
                        return None;
                    }
                    key_file = Some(PathBuf::from(val));
                } else {
                    let val = arg.strip_prefix("--profile=")?;
                    if profile.is_some() {
                        return None;
                    }
                    profile = Some(parse_profile_arg(val)?);
                }
            }
        }
    }

    if !seen_key {
        return None;
    }
    let mode = if seen_json {
        OutputMode::Json
    } else if seen_quiet {
        OutputMode::Quiet
    } else {
        OutputMode::Human
    };
    Some(FastPath::Key {
        mode,
        key_file,
        profile,
    })
}

fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    if args.len() > MAX_FAST_PATH_ARGS {
        return None;
    }
    if let Some(mode) = match_version_fast_path(args) {
        return Some(FastPath::Version(mode));
    }
    match_key_fast_path(args)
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
    let raw_args: Vec<OsString> = std::env::args_os()
        .skip(1)
        .take(MAX_FAST_PATH_ARGS.saturating_add(1))
        .collect();
    match match_fast_path(&raw_args) {
        Some(FastPath::Version(mode)) => {
            return finish_exit(version::version_with_mode(mode), "version", mode, false);
        }
        Some(FastPath::Key {
            mode,
            key_file,
            profile,
        }) => {
            let args = KeyArgs::plain(key_file, profile);
            return finish_exit(keys::key_with_mode(&args, mode), "key", mode, false);
        }
        None => {}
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

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn fast_path_matches_version_variants_in_any_order() {
        assert_eq!(
            match_fast_path(&os_args(&["--version"])),
            Some(FastPath::Version(OutputMode::Human))
        );
        assert_eq!(
            match_fast_path(&os_args(&["-V"])),
            Some(FastPath::Version(OutputMode::Human))
        );
        assert_eq!(
            match_fast_path(&os_args(&["--version", "--json"])),
            Some(FastPath::Version(OutputMode::Json))
        );
        assert_eq!(
            match_fast_path(&os_args(&["--json", "--version"])),
            Some(FastPath::Version(OutputMode::Json))
        );
        assert_eq!(
            match_fast_path(&os_args(&["-V", "--json"])),
            Some(FastPath::Version(OutputMode::Json))
        );
        assert_eq!(
            match_fast_path(&os_args(&["--json", "-V"])),
            Some(FastPath::Version(OutputMode::Json))
        );
        assert_eq!(
            match_fast_path(&os_args(&["--version", "-q"])),
            Some(FastPath::Version(OutputMode::Quiet))
        );
        assert_eq!(
            match_fast_path(&os_args(&["-q", "--version"])),
            Some(FastPath::Version(OutputMode::Quiet))
        );
        assert_eq!(
            match_fast_path(&os_args(&["--version", "--quiet"])),
            Some(FastPath::Version(OutputMode::Quiet))
        );
        assert_eq!(
            match_fast_path(&os_args(&["--quiet", "--version"])),
            Some(FastPath::Version(OutputMode::Quiet))
        );
        assert_eq!(
            match_fast_path(&os_args(&["-V", "-q"])),
            Some(FastPath::Version(OutputMode::Quiet))
        );
        assert_eq!(
            match_fast_path(&os_args(&["-q", "-V"])),
            Some(FastPath::Version(OutputMode::Quiet))
        );
        assert_eq!(
            match_fast_path(&os_args(&["-V", "--quiet"])),
            Some(FastPath::Version(OutputMode::Quiet))
        );
        assert_eq!(
            match_fast_path(&os_args(&["--quiet", "-V"])),
            Some(FastPath::Version(OutputMode::Quiet))
        );
    }

    #[test]
    fn fast_path_matches_plain_key_variants_in_valid_positions() {
        assert_eq!(
            match_fast_path(&os_args(&["key"])),
            Some(FastPath::Key {
                mode: OutputMode::Human,
                key_file: None,
                profile: None,
            })
        );
        for args in [&["key", "--json"][..], &["--json", "key"]] {
            assert_eq!(
                match_fast_path(&os_args(args)),
                Some(FastPath::Key {
                    mode: OutputMode::Json,
                    key_file: None,
                    profile: None,
                }),
                "args={args:?}"
            );
        }
        for args in [
            &["key", "-q"][..],
            &["-q", "key"],
            &["key", "--quiet"],
            &["--quiet", "key"],
        ] {
            assert_eq!(
                match_fast_path(&os_args(args)),
                Some(FastPath::Key {
                    mode: OutputMode::Quiet,
                    key_file: None,
                    profile: None,
                }),
                "args={args:?}"
            );
        }
        for args in [
            &["key", "--key-file", "/tmp/ci.key", "--json"][..],
            &["--json", "key", "--key-file=/tmp/ci.key"],
            &["key", "--json", "--key-file=/tmp/ci.key"],
        ] {
            assert_eq!(
                match_fast_path(&os_args(args)),
                Some(FastPath::Key {
                    mode: OutputMode::Json,
                    key_file: Some(PathBuf::from("/tmp/ci.key")),
                    profile: None,
                }),
                "args={args:?}"
            );
        }
        for args in [
            &["key", "--profile", "strict", "--key-file", "k.txt", "-q"][..],
            &["--quiet", "key", "--key-file=k.txt", "--profile=strict"],
            &["key", "-q", "--profile=strict", "--key-file", "k.txt"],
        ] {
            assert_eq!(
                match_fast_path(&os_args(args)),
                Some(FastPath::Key {
                    mode: OutputMode::Quiet,
                    key_file: Some(PathBuf::from("k.txt")),
                    profile: Some(ProfileArg::Strict),
                }),
                "args={args:?}"
            );
        }
        assert_eq!(
            match_fast_path(&os_args(&["key", "--profile=default"])),
            Some(FastPath::Key {
                mode: OutputMode::Human,
                key_file: None,
                profile: Some(ProfileArg::Default),
            })
        );
    }

    #[test]
    fn fast_path_falls_through_on_conflicts_help_duplicates_and_subcommands() {
        for args in [
            &[][..],
            &["-h"],
            &["--help"],
            &["--version", "--help"],
            &["--version", "--json", "--quiet"],
            &["--version", "--json", "-q"],
            &["-V", "--json", "-q"],
            &["--version", "--version"],
            &["-V", "--version"],
            &["-Vq"],
            &["--json"],
            &["--quiet"],
            &["--version", "key"],
            &["key", "--version"],
            &["key", "-h"],
            &["key", "--help"],
            &["--help", "key"],
            &["key", "--json", "--quiet"],
            &["--json", "key", "-q"],
            &["-q", "key", "--json"],
            &["--json", "key", "--json"],
            &["-q", "key", "--quiet"],
            &["key", "-q", "-q"],
            &["--key-file", "k.txt", "key"],
            &["--key-file=k.txt", "key"],
            &["--profile", "strict", "key"],
            &["--profile=strict", "key"],
            &["key", "--key-file"],
            &["key", "--key-file="],
            &["key", "--key-file", "-h"],
            &["key", "--key-file=-h"],
            &["key", "--key-file", "a", "--key-file", "b"],
            &["key", "--key-file=a", "--key-file=b"],
            &["key", "--profile"],
            &["key", "--profile="],
            &["key", "--profile", "unknown"],
            &["key", "--profile=STRICT"],
            &["key", "--profile", "default", "--profile=strict"],
            &["key", "--color", "never"],
            &["--color=always", "key"],
            &["key", "--signer-backend", "software"],
            &["key", "--key-uri", "file:///tmp/k"],
            &["key", "--ca-bundle", "/tmp/ca.pem"],
            &["key", "--", "--json"],
            &["key", "rotate"],
            &["key", "revoke"],
            &["key", "attest-oidc"],
            &["--json", "key", "rotate"],
            &["key", "--unknown"],
            &["key", "extra"],
            &[
                "key",
                "--json",
                "--key-file",
                "a",
                "--profile",
                "strict",
                "--extra",
            ],
            &["sign", "file.bin"],
        ] {
            assert_eq!(match_fast_path(&os_args(args)), None, "args={args:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn fast_path_rejects_non_utf8_arg() {
        use std::os::unix::ffi::OsStrExt;
        let bad = OsStr::from_bytes(b"\xff").to_os_string();
        assert_eq!(
            match_fast_path(&[OsString::from("--version"), bad.clone()]),
            None
        );
        assert_eq!(match_fast_path(&[OsString::from("key"), bad.clone()]), None);
        assert_eq!(
            match_fast_path(&[OsString::from("key"), OsString::from("--key-file"), bad]),
            None
        );
    }

    #[test]
    fn unified_flags_color_output_alias_and_force_parse() {
        for args in [
            &["pqvcs-sign", "--color", "never", "key"][..],
            &["pqvcs-sign", "--color=always", "key"],
            &["pqvcs-sign", "key", "--color", "auto"],
            &["pqvcs-sign", "keygen", "-o", "ci.key"],
            &["pqvcs-sign", "keygen", "--output", "ci.key"],
            &["pqvcs-sign", "keygen", "--out", "ci.key"],
            &["pqvcs-sign", "sign", "-f", "artifact.tar.gz"],
        ] {
            assert!(
                Cli::try_parse_from(args).is_ok(),
                "expected Ok parse for {args:?}"
            );
        }
    }
}
