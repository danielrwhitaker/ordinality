//! CLI argument definitions and two-stage lazy `clap` subcommand dispatch for
//! `pqvcs-sign`.
//!
//! Stage one scans `args` past leading global flags (`--json`, `-q`, `--quiet`,
//! `--color <WHEN>`, `--color=<WHEN>`) to identify the top-level subcommand
//! (and, for `key`, an optional nested lifecycle child: `rotate`, `revoke`, or
//! `attest-oidc`). Stage two builds a scoped `clap::Command` containing only
//! [`GlobalArgs`] and the matched command path, falling back to full
//! [`Cli::command()`] whenever top-level help/version, `key` help, unknown
//! flags, `--`, or non-UTF-8 flag tokens are encountered.

use std::ffi::{OsStr, OsString};

use clap::error::ErrorKind;
use clap::{
    Args, Command as ClapCommand, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum,
};

use crate::git_signer::GitSignerArgs;
use crate::keys::{KeyArgs, KeyBaseArgs, KeyCommand};
use crate::oidc::AttestOidcArgs;
use crate::output::OutputMode;
use crate::revocation::{KeyRevokeArgs, KeyRotateArgs};
use crate::setup_ci::{KeygenArgs, SetupCiArgs};
use crate::sign::SignArgs;
use crate::verify::{InspectArgs, VerifyArgs};

/// Global `--color` flag value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ColorChoice {
    /// Enable ANSI color automatically on interactive terminals unless disabled by environment.
    #[default]
    Auto,
    /// Always emit ANSI color for human-readable output (still forced off for JSON output).
    Always,
    /// Never emit ANSI color.
    Never,
}

/// Global flags accepted before or after any `pqvcs-sign` subcommand.
#[derive(Debug, Args)]
pub struct GlobalArgs {
    /// Write one minified JSON envelope (`ordinality.sign.v1`) instead of human prose.
    #[arg(long, global = true, conflicts_with = "quiet")]
    pub json: bool,
    /// Suppress standard output on success.
    #[arg(short = 'q', long, global = true, conflicts_with = "json")]
    pub quiet: bool,
    /// When to emit ANSI color in human-readable output.
    #[arg(
        long = "color",
        value_enum,
        default_value_t = ColorChoice::Auto,
        value_name = "WHEN",
        global = true
    )]
    pub color: ColorChoice,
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
pub struct Cli {
    /// Print the version, the build kind and the composite algorithm ID.
    #[arg(short = 'V', long)]
    pub version: bool,
    /// Global output and color flags.
    #[command(flatten)]
    pub global: GlobalArgs,
    /// The selected subcommand.
    #[command(subcommand)]
    pub command: Option<Command>,
}

impl Cli {
    /// Resolves the active [`OutputMode`] from the parsed global flags.
    pub fn output_mode(&self) -> OutputMode {
        if self.global.json {
            OutputMode::Json
        } else if self.global.quiet {
            OutputMode::Quiet
        } else {
            OutputMode::Human
        }
    }
}

/// Top-level `pqvcs-sign` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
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
    /// Wire/CLI name of this subcommand.
    pub fn name(&self) -> &'static str {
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

fn is_version_flag(arg: &OsStr) -> bool {
    arg == OsStr::new("--version") || arg == OsStr::new("-V")
}

fn is_quiet_flag(arg: &OsStr) -> bool {
    arg == OsStr::new("-q") || arg == OsStr::new("--quiet")
}

/// Fast path for bare `--version` / `-V` (optionally combined with `--json`,
/// `-q`, or `--quiet`), bypassing `clap` completely.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TopCommand {
    Sign,
    Verify,
    Inspect,
    Key,
    SetupCi,
    Keygen,
    GitSigner,
}

impl TopCommand {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "sign" => Some(Self::Sign),
            "verify" => Some(Self::Verify),
            "inspect" => Some(Self::Inspect),
            "key" => Some(Self::Key),
            "setup-ci" => Some(Self::SetupCi),
            "keygen" => Some(Self::Keygen),
            "git-signer" => Some(Self::GitSigner),
            _ => None,
        }
    }

    fn cli_name(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Verify => "verify",
            Self::Inspect => "inspect",
            Self::Key => "key",
            Self::SetupCi => "setup-ci",
            Self::Keygen => "keygen",
            Self::GitSigner => "git-signer",
        }
    }

    fn apply_about(self, cmd: ClapCommand) -> ClapCommand {
        match self {
            Self::Sign => cmd
                .about("Sign files: writes <file>.pqsig for each one")
                .long_about(None),
            Self::Verify => cmd
                .about("Verify files against Key_IDs the project publishes")
                .long_about(None),
            Self::Inspect => cmd
                .about("Show what a .pqsig file says, without verifying anything")
                .long_about(None),
            Self::Key => cmd
                .about("Show the Key_ID and profile this computer would sign with (creates a laptop key if missing outside CI)")
                .long_about(None),
            Self::SetupCi => cmd
                .about("Create a CI signing key and save it as a GitHub Actions secret (or print it to stdout with --print-secret)")
                .long_about(None),
            Self::Keygen => cmd
                .about("Generate a new local or CI signing key and write it to a new file")
                .long_about(None),
            Self::GitSigner => cmd
                .about("Git gpg.program adapter for signing and verifying commits and tags")
                .long_about(None),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyChild {
    Rotate,
    Revoke,
    AttestOidc,
}

impl KeyChild {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "rotate" => Some(Self::Rotate),
            "revoke" => Some(Self::Revoke),
            "attest-oidc" => Some(Self::AttestOidc),
            _ => None,
        }
    }

    fn build_command(self) -> ClapCommand {
        match self {
            Self::Rotate => KeyRotateArgs::augment_args(ClapCommand::new("rotate"))
                .about("Rotate a signing key, generating a replacement key and signed rotation manifest")
                .long_about(None),
            Self::Revoke => KeyRevokeArgs::augment_args(ClapCommand::new("revoke"))
                .about("Revoke a signing key, emitting or updating a signed revocation manifest")
                .long_about(None),
            Self::AttestOidc => AttestOidcArgs::augment_args(ClapCommand::new("attest-oidc"))
                .about("Bind an ephemeral signing key to a GitHub OIDC JWT and optional RFC 3161 timestamp")
                .long_about(None),
        }
    }

    fn extract(self, matches: &clap::ArgMatches) -> Result<KeyCommand, clap::Error> {
        match self {
            Self::Rotate => Ok(KeyCommand::Rotate(KeyRotateArgs::from_arg_matches(
                matches,
            )?)),
            Self::Revoke => Ok(KeyCommand::Revoke(KeyRevokeArgs::from_arg_matches(
                matches,
            )?)),
            Self::AttestOidc => Ok(KeyCommand::AttestOidc(AttestOidcArgs::from_arg_matches(
                matches,
            )?)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyDispatch {
    /// `pqvcs-sign key` with no nested lifecycle subcommand.
    BaseOnly,
    /// `pqvcs-sign key <child>` with a single matched lifecycle subcommand.
    Child(KeyChild),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StageOneMatch {
    top: TopCommand,
    key_dispatch: Option<KeyDispatch>,
}

fn is_hyphen_prefixed(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().first() == Some(&b'-')
}

/// Skip known leading global flags starting at `idx`, returning the index of
/// the first non-flag token or `None` to fall back to full `Cli::command()`.
fn skip_global_flags(args: &[OsString], mut idx: usize) -> Option<usize> {
    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if matches!(text, "--" | "-h" | "--help" | "-V" | "--version") {
            return None;
        }
        if matches!(text, "--json" | "-q" | "--quiet") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            let next = args.get(idx.saturating_add(1))?;
            let next_text = next.to_str()?;
            if next_text.starts_with('-') {
                return None;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if text.starts_with("--color=") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return None;
        }
        return Some(idx);
    }
    None
}

fn has_help_flag_before_separator(args: &[OsString]) -> bool {
    for arg in args {
        if arg == OsStr::new("--") {
            return false;
        }
        if arg == OsStr::new("-h") || arg == OsStr::new("--help") {
            return true;
        }
    }
    false
}

/// Inspect arguments following `key` to determine whether a nested lifecycle
/// subcommand (`rotate`, `revoke`, `attest-oidc`) is invoked, whether only
/// base `key` flags are present, or whether parsing should fall back to full
/// `Cli::command()`.
fn scan_key_dispatch(args: &[OsString], start_idx: usize) -> Option<KeyDispatch> {
    let after_key = args.get(start_idx..).unwrap_or_default();
    if has_help_flag_before_separator(after_key) {
        return None;
    }

    let mut idx = start_idx;
    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if matches!(text, "--" | "-h" | "--help" | "-V" | "--version") {
            return None;
        }
        if matches!(text, "--json" | "-q" | "--quiet") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            let next = args.get(idx.saturating_add(1))?;
            let next_text = next.to_str()?;
            if next_text.starts_with('-') {
                return None;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if text.starts_with("--color=") {
            idx = idx.saturating_add(1);
            continue;
        }
        if matches!(
            text,
            "--key-file" | "--signer-backend" | "--key-uri" | "--ca-bundle" | "--profile"
        ) {
            let next = args.get(idx.saturating_add(1))?;
            if is_hyphen_prefixed(next.as_os_str()) {
                return None;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if text.starts_with("--key-file=")
            || text.starts_with("--signer-backend=")
            || text.starts_with("--key-uri=")
            || text.starts_with("--ca-bundle=")
            || text.starts_with("--profile=")
        {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return None;
        }
        let child = KeyChild::from_name(text)?;
        return Some(KeyDispatch::Child(child));
    }

    Some(KeyDispatch::BaseOnly)
}

fn scan_stage_one(args: &[OsString]) -> Option<StageOneMatch> {
    if has_help_flag_before_separator(args.get(1..).unwrap_or_default()) {
        return None;
    }
    let top_idx = skip_global_flags(args, 1)?;
    let top_name = args.get(top_idx)?.to_str()?;
    let top = TopCommand::from_name(top_name)?;

    if top != TopCommand::Key {
        return Some(StageOneMatch {
            top,
            key_dispatch: None,
        });
    }

    let key_dispatch = scan_key_dispatch(args, top_idx.saturating_add(1))?;
    Some(StageOneMatch {
        top,
        key_dispatch: Some(key_dispatch),
    })
}

fn build_top_subcommand(stage_one: StageOneMatch) -> ClapCommand {
    let base = ClapCommand::new(stage_one.top.cli_name());
    let cmd = match stage_one.top {
        TopCommand::Sign => SignArgs::augment_args(base),
        TopCommand::Verify => VerifyArgs::augment_args(base),
        TopCommand::Inspect => InspectArgs::augment_args(base),
        TopCommand::Key => {
            let base = KeyBaseArgs::augment_args(base).disable_help_subcommand(true);
            match stage_one.key_dispatch {
                Some(KeyDispatch::Child(child)) => base.subcommand(child.build_command()),
                Some(KeyDispatch::BaseOnly) | None => base,
            }
        }
        TopCommand::SetupCi => SetupCiArgs::augment_args(base),
        TopCommand::Keygen => KeygenArgs::augment_args(base),
        TopCommand::GitSigner => GitSignerArgs::augment_args(base),
    };
    stage_one.top.apply_about(cmd)
}

fn build_scoped_command(stage_one: StageOneMatch) -> ClapCommand {
    let root = ClapCommand::new("pqvcs-sign")
        .disable_version_flag(true)
        .arg_required_else_help(true)
        .disable_help_subcommand(true);
    let root = GlobalArgs::augment_args(root);
    root.subcommand(build_top_subcommand(stage_one))
}

fn extract_top_command(
    stage_one: StageOneMatch,
    sub_matches: &clap::ArgMatches,
) -> Result<Option<Command>, clap::Error> {
    let command = match stage_one.top {
        TopCommand::Sign => Command::Sign(SignArgs::from_arg_matches(sub_matches)?),
        TopCommand::Verify => Command::Verify(Box::new(VerifyArgs::from_arg_matches(sub_matches)?)),
        TopCommand::Inspect => Command::Inspect(InspectArgs::from_arg_matches(sub_matches)?),
        TopCommand::Key => {
            let base = KeyBaseArgs::from_arg_matches(sub_matches)?;
            let action = match stage_one.key_dispatch {
                Some(KeyDispatch::Child(child)) => {
                    let Some((_, child_matches)) = sub_matches.subcommand() else {
                        return Ok(None);
                    };
                    Some(child.extract(child_matches)?)
                }
                Some(KeyDispatch::BaseOnly) | None => None,
            };
            Command::Key(base.into_key_args(action))
        }
        TopCommand::SetupCi => Command::SetupCi(SetupCiArgs::from_arg_matches(sub_matches)?),
        TopCommand::Keygen => Command::Keygen(KeygenArgs::from_arg_matches(sub_matches)?),
        TopCommand::GitSigner => Command::GitSigner(GitSignerArgs::from_arg_matches(sub_matches)?),
    };
    Ok(Some(command))
}

fn validate_cli(cli: &Cli, cmd: &mut ClapCommand) -> Result<(), clap::Error> {
    if cli.global.json && cli.global.quiet {
        return Err(cmd.error(
            ErrorKind::ArgumentConflict,
            "--json can't be combined with --quiet",
        ));
    }
    if matches!(cli.command, Some(Command::SetupCi(ref a)) if a.print_secret)
        && (cli.global.json || cli.global.quiet)
    {
        return Err(cmd.error(
            ErrorKind::ArgumentConflict,
            "--print-secret can't be combined with --json or --quiet",
        ));
    }
    match (&cli.command, cli.version) {
        (None, true) | (Some(_), false) => Ok(()),
        (Some(_), true) => Err(cmd.error(
            ErrorKind::ArgumentConflict,
            "--version can't be combined with a command",
        )),
        (None, false) => Err(cmd.error(ErrorKind::MissingSubcommand, "a command is required")),
    }
}

/// Parses `args` (including `argv[0]`) using two-stage lazy `clap` dispatch,
/// falling back to full [`Cli::command()`] when required, and applies all
/// post-parse conflict checks.
pub fn parse_cli_from(args: &[OsString]) -> Result<Cli, clap::Error> {
    if let Some(stage_one) = scan_stage_one(args) {
        let mut cmd = build_scoped_command(stage_one);
        let matches = cmd.try_get_matches_from_mut(args)?;
        let global = GlobalArgs::from_arg_matches(&matches).map_err(|err| err.format(&mut cmd))?;
        if let Some((_, sub_matches)) = matches.subcommand()
            && let Some(command) =
                extract_top_command(stage_one, sub_matches).map_err(|err| err.format(&mut cmd))?
        {
            let cli = Cli {
                version: false,
                global,
                command: Some(command),
            };
            validate_cli(&cli, &mut cmd)?;
            return Ok(cli);
        }
    }

    let mut cmd = Cli::command();
    let matches = cmd.try_get_matches_from_mut(args)?;
    let cli = Cli::from_arg_matches(&matches).map_err(|err| err.format(&mut cmd))?;
    validate_cli(&cli, &mut cmd)?;
    Ok(cli)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    fn count_subcommands(cmd: &ClapCommand) -> usize {
        cmd.get_subcommands()
            .map(|sub| 1 + count_subcommands(sub))
            .sum()
    }

    fn parse_full_cli(args: &[OsString]) -> Result<Cli, clap::Error> {
        let mut cmd = Cli::command();
        let matches = cmd.try_get_matches_from_mut(args)?;
        let cli = Cli::from_arg_matches(&matches).map_err(|err| err.format(&mut cmd))?;
        validate_cli(&cli, &mut cmd)?;
        Ok(cli)
    }

    fn assert_parse_matches_full_cli(args: &[&str]) {
        let mut full_args = Vec::with_capacity(args.len() + 1);
        full_args.push(OsString::from("pqvcs-sign"));
        full_args.extend(args.iter().map(OsString::from));

        let expected = parse_full_cli(&full_args);
        let actual = parse_cli_from(&full_args);

        match (expected, actual) {
            (Ok(exp), Ok(act)) => {
                assert_eq!(
                    format!("{exp:?}"),
                    format!("{act:?}"),
                    "parsed Cli mismatch for args={args:?}"
                );
            }
            (Err(exp), Err(act)) => {
                assert_eq!(
                    exp.kind(),
                    act.kind(),
                    "clap error kind mismatch for args={args:?}\nexpected:\n{}\nactual:\n{}",
                    exp.render(),
                    act.render(),
                );
                assert_eq!(
                    exp.exit_code(),
                    act.exit_code(),
                    "exit code mismatch for args={args:?}"
                );
                assert_eq!(
                    exp.render().to_string(),
                    act.render().to_string(),
                    "rendered output mismatch for args={args:?}"
                );
            }
            (Ok(exp), Err(act)) => {
                panic!(
                    "expected Ok({exp:?}) for args={args:?}, got Err:\n{}",
                    act.render()
                );
            }
            (Err(exp), Ok(act)) => {
                panic!(
                    "expected Err({}) for args={args:?}, got Ok({act:?})",
                    exp.render()
                );
            }
        }
    }

    #[test]
    fn fast_path_matches_version_variants_in_any_order() {
        assert_eq!(
            match_fast_path(&os_args(&["--version"])),
            Some(OutputMode::Human)
        );
        assert_eq!(match_fast_path(&os_args(&["-V"])), Some(OutputMode::Human));
        assert_eq!(
            match_fast_path(&os_args(&["--version", "--json"])),
            Some(OutputMode::Json)
        );
        assert_eq!(
            match_fast_path(&os_args(&["--json", "--version"])),
            Some(OutputMode::Json)
        );
        assert_eq!(
            match_fast_path(&os_args(&["-V", "--json"])),
            Some(OutputMode::Json)
        );
        assert_eq!(
            match_fast_path(&os_args(&["--json", "-V"])),
            Some(OutputMode::Json)
        );
        assert_eq!(
            match_fast_path(&os_args(&["--version", "-q"])),
            Some(OutputMode::Quiet)
        );
        assert_eq!(
            match_fast_path(&os_args(&["-q", "--version"])),
            Some(OutputMode::Quiet)
        );
        assert_eq!(
            match_fast_path(&os_args(&["--version", "--quiet"])),
            Some(OutputMode::Quiet)
        );
        assert_eq!(
            match_fast_path(&os_args(&["--quiet", "--version"])),
            Some(OutputMode::Quiet)
        );
        assert_eq!(
            match_fast_path(&os_args(&["-V", "-q"])),
            Some(OutputMode::Quiet)
        );
        assert_eq!(
            match_fast_path(&os_args(&["-q", "-V"])),
            Some(OutputMode::Quiet)
        );
        assert_eq!(
            match_fast_path(&os_args(&["-V", "--quiet"])),
            Some(OutputMode::Quiet)
        );
        assert_eq!(
            match_fast_path(&os_args(&["--quiet", "-V"])),
            Some(OutputMode::Quiet)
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
            &["key"],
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
        assert_eq!(match_fast_path(&[OsString::from("--version"), bad]), None);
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
                parse_cli_from(&os_args(args)).is_ok(),
                "expected Ok parse for {args:?}"
            );
        }
    }

    #[test]
    fn two_stage_registry_covers_every_top_and_key_subcommand_and_key_flags() {
        let full = Cli::command();
        let mut top_count = 0usize;
        for top_sub in full.get_subcommands() {
            let top_name = top_sub.get_name();
            if top_name == "help" {
                continue;
            }
            top_count += 1;
            let top = TopCommand::from_name(top_name)
                .unwrap_or_else(|| panic!("TopCommand missing {top_name:?}"));
            assert_eq!(top.cli_name(), top_name);

            if top == TopCommand::Key {
                let mut child_count = 0usize;
                for child_sub in top_sub.get_subcommands() {
                    let child_name = child_sub.get_name();
                    if child_name == "help" {
                        continue;
                    }
                    child_count += 1;
                    assert!(
                        KeyChild::from_name(child_name).is_some(),
                        "KeyChild missing {child_name:?}"
                    );
                }
                assert_eq!(child_count, 3);

                // Verify KeyBaseArgs flags stay in lockstep with KeyArgs flags.
                let canonical_args: Vec<_> = KeyArgs::augment_args(ClapCommand::new("key"))
                    .get_arguments()
                    .map(|a| {
                        (
                            a.get_id().as_str().to_owned(),
                            a.get_long().map(str::to_owned),
                        )
                    })
                    .collect();
                let base_args: Vec<_> = KeyBaseArgs::augment_args(ClapCommand::new("key"))
                    .get_arguments()
                    .map(|a| {
                        (
                            a.get_id().as_str().to_owned(),
                            a.get_long().map(str::to_owned),
                        )
                    })
                    .collect();
                assert_eq!(canonical_args, base_args);
            }
        }
        assert_eq!(top_count, 7);
    }

    #[test]
    fn stage_one_matches_all_top_and_nested_key_subcommands_and_global_flags() {
        let cases: &[(&[&str], StageOneMatch)] = &[
            (
                &["pqvcs-sign", "sign", "file.bin"],
                StageOneMatch {
                    top: TopCommand::Sign,
                    key_dispatch: None,
                },
            ),
            (
                &["pqvcs-sign", "--json", "verify", "--key", "00", "file.bin"],
                StageOneMatch {
                    top: TopCommand::Verify,
                    key_dispatch: None,
                },
            ),
            (
                &["pqvcs-sign", "--color", "never", "inspect", "a.pqsig"],
                StageOneMatch {
                    top: TopCommand::Inspect,
                    key_dispatch: None,
                },
            ),
            (
                &[
                    "pqvcs-sign",
                    "--color=always",
                    "-q",
                    "setup-ci",
                    "--repo",
                    "o/n",
                ],
                StageOneMatch {
                    top: TopCommand::SetupCi,
                    key_dispatch: None,
                },
            ),
            (
                &["pqvcs-sign", "--quiet", "keygen", "-o", "ci.key"],
                StageOneMatch {
                    top: TopCommand::Keygen,
                    key_dispatch: None,
                },
            ),
            (
                &["pqvcs-sign", "git-signer", "-bsau", "alice"],
                StageOneMatch {
                    top: TopCommand::GitSigner,
                    key_dispatch: None,
                },
            ),
            (
                &["pqvcs-sign", "key"],
                StageOneMatch {
                    top: TopCommand::Key,
                    key_dispatch: Some(KeyDispatch::BaseOnly),
                },
            ),
            (
                &["pqvcs-sign", "--json", "key", "--key-file", "ci.key"],
                StageOneMatch {
                    top: TopCommand::Key,
                    key_dispatch: Some(KeyDispatch::BaseOnly),
                },
            ),
            (
                &[
                    "pqvcs-sign",
                    "key",
                    "--key-file=ci.key",
                    "--profile=strict",
                    "--json",
                ],
                StageOneMatch {
                    top: TopCommand::Key,
                    key_dispatch: Some(KeyDispatch::BaseOnly),
                },
            ),
            (
                &[
                    "pqvcs-sign",
                    "key",
                    "rotate",
                    "--new-key-out",
                    "a",
                    "--manifest-out",
                    "b",
                ],
                StageOneMatch {
                    top: TopCommand::Key,
                    key_dispatch: Some(KeyDispatch::Child(KeyChild::Rotate)),
                },
            ),
            (
                &[
                    "pqvcs-sign",
                    "--color",
                    "never",
                    "key",
                    "--json",
                    "revoke",
                    "--out",
                    "m.json",
                ],
                StageOneMatch {
                    top: TopCommand::Key,
                    key_dispatch: Some(KeyDispatch::Child(KeyChild::Revoke)),
                },
            ),
            (
                &["pqvcs-sign", "key", "attest-oidc", "--out", "a.json"],
                StageOneMatch {
                    top: TopCommand::Key,
                    key_dispatch: Some(KeyDispatch::Child(KeyChild::AttestOidc)),
                },
            ),
        ];

        for (args, expected) in cases {
            assert_eq!(
                scan_stage_one(&os_args(args)),
                Some(*expected),
                "args={args:?}"
            );
        }
    }

    #[test]
    fn stage_one_falls_back_for_help_version_unknowns_and_separators() {
        for args in [
            &["pqvcs-sign"][..],
            &["pqvcs-sign", "-h"],
            &["pqvcs-sign", "--help"],
            &["pqvcs-sign", "-V"],
            &["pqvcs-sign", "--version"],
            &["pqvcs-sign", "--version", "key"],
            &["pqvcs-sign", "--json", "--help"],
            &["pqvcs-sign", "--", "inspect", "a.pqsig"],
            &["pqvcs-sign", "--unknown-flag", "inspect", "a.pqsig"],
            &["pqvcs-sign", "--color"],
            &["pqvcs-sign", "--color", "-h", "key"],
            &["pqvcs-sign", "no-such-command"],
            &["pqvcs-sign", "help"],
            &["pqvcs-sign", "help", "inspect"],
            &["pqvcs-sign", "key", "-h"],
            &["pqvcs-sign", "key", "--help"],
            &["pqvcs-sign", "key", "rotate", "--help"],
            &["pqvcs-sign", "key", "help"],
            &["pqvcs-sign", "key", "unknown-child"],
            &["pqvcs-sign", "key", "--unknown"],
            &["pqvcs-sign", "key", "--key-file"],
            &["pqvcs-sign", "key", "--key-file", "-h"],
            &["pqvcs-sign", "key", "--"],
        ] {
            assert_eq!(scan_stage_one(&os_args(args)), None, "args={args:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn stage_one_falls_back_on_non_utf8_flag_tokens() {
        use std::os::unix::ffi::OsStrExt;
        let bad = OsStr::from_bytes(b"--\xff").to_os_string();
        let bad_val = OsStr::from_bytes(b"\xff").to_os_string();

        assert_eq!(
            scan_stage_one(&[
                OsString::from("pqvcs-sign"),
                bad.clone(),
                OsString::from("inspect"),
            ]),
            None
        );
        assert_eq!(
            scan_stage_one(&[
                OsString::from("pqvcs-sign"),
                OsString::from("--color"),
                bad_val.clone(),
                OsString::from("key"),
            ]),
            None
        );
        assert_eq!(
            scan_stage_one(&[OsString::from("pqvcs-sign"), OsString::from("key"), bad,]),
            None
        );
        assert_eq!(
            scan_stage_one(&[OsString::from("pqvcs-sign"), OsString::from("key"), bad_val,]),
            None
        );
    }

    #[test]
    fn scoped_commands_only_build_matched_subcommand_path() {
        let full_count = count_subcommands(&Cli::command());
        assert_eq!(full_count, 10, "expected 7 top + 3 key subcommands");

        for (args, expected_subcommands) in [
            (&["pqvcs-sign", "sign", "file.bin"][..], 1usize),
            (&["pqvcs-sign", "verify", "--key", "00", "file.bin"], 1),
            (&["pqvcs-sign", "inspect", "file.pqsig", "--json"], 1),
            (&["pqvcs-sign", "key", "--key-file", "ci.key", "--json"], 1),
            (&["pqvcs-sign", "setup-ci", "--repo", "o/n"], 1),
            (&["pqvcs-sign", "keygen", "-o", "ci.key"], 1),
            (&["pqvcs-sign", "git-signer", "-bsau", "alice"], 1),
            (
                &[
                    "pqvcs-sign",
                    "key",
                    "rotate",
                    "--new-key-out",
                    "a",
                    "--manifest-out",
                    "b",
                ],
                2,
            ),
            (&["pqvcs-sign", "key", "revoke", "--out", "m.json"], 2),
            (&["pqvcs-sign", "key", "attest-oidc", "--out", "a.json"], 2),
        ] {
            let stage_one = scan_stage_one(&os_args(args))
                .unwrap_or_else(|| panic!("expected stage_one match for {args:?}"));
            let scoped = build_scoped_command(stage_one);
            let scoped_count = count_subcommands(&scoped);
            assert_eq!(
                scoped_count, expected_subcommands,
                "expected {expected_subcommands} subcommand(s) for {args:?}, got {scoped_count} (full={full_count})"
            );
        }
    }

    #[test]
    fn differential_parity_matches_full_cli_across_commands_flags_help_and_errors() {
        let valid_key_id = "0".repeat(96);
        let cases: Vec<Vec<&str>> = vec![
            // Top-level help, version, and errors
            vec![],
            vec!["-h"],
            vec!["--help"],
            vec!["-V"],
            vec!["--version"],
            vec!["--version", "--json"],
            vec!["--version", "-q"],
            vec!["--version", "key"],
            vec!["--json", "--quiet", "key"],
            vec!["key", "--json", "-q"],
            vec!["--unknown", "key"],
            vec!["no-such-command"],
            vec!["--", "inspect", "a.pqsig"],
            vec!["--color", "invalid", "key"],
            vec!["--color"],
            // All 7 top-level subcommands with leading and trailing global flags
            vec!["sign", "artifact.tar.gz"],
            vec![
                "--json",
                "sign",
                "-f",
                "--hash",
                "sha512",
                "artifact.tar.gz",
            ],
            vec!["sign", "artifact.tar.gz", "--color", "never", "-q"],
            vec!["verify", "--key", &valid_key_id, "artifact.tar.gz"],
            vec![
                "--color=always",
                "verify",
                "--key",
                &valid_key_id,
                "artifact.tar.gz",
                "--json",
            ],
            vec!["inspect", "artifact.tar.gz.pqsig"],
            vec!["--json", "inspect", "artifact.tar.gz.pqsig"],
            vec!["inspect", "artifact.tar.gz.pqsig", "--color=never", "-q"],
            vec!["key"],
            vec!["--json", "key", "--key-file", "ci.key"],
            vec![
                "--color",
                "never",
                "key",
                "--key-file=ci.key",
                "--profile",
                "strict",
                "--quiet",
            ],
            vec!["setup-ci", "--repo", "octo/repo"],
            vec!["setup-ci", "--repo", "octo/repo", "--print-secret"],
            vec![
                "setup-ci",
                "--repo",
                "octo/repo",
                "--print-secret",
                "--json",
            ],
            vec![
                "--quiet",
                "setup-ci",
                "--repo",
                "octo/repo",
                "--print-secret",
            ],
            vec!["keygen", "-o", "ci.key"],
            vec!["--json", "keygen", "--out", "ci.key", "--profile", "strict"],
            vec!["git-signer", "-bsau", "alice"],
            vec![
                "--color=auto",
                "git-signer",
                "--verify",
                "sig.asc",
                "payload.bin",
            ],
            // All 3 nested key lifecycle subcommands
            vec![
                "key",
                "rotate",
                "--new-key-out",
                "new.key",
                "--manifest-out",
                "rot.json",
            ],
            vec![
                "--json",
                "key",
                "rotate",
                "--new-key-out",
                "new.key",
                "--manifest-out",
                "rot.json",
                "--reason",
                "scheduled",
            ],
            vec![
                "key",
                "--key-file",
                "old.key",
                "rotate",
                "--new-key-out",
                "new.key",
                "--manifest-out",
                "rot.json",
            ],
            vec!["key", "revoke", "--out", "rev.json"],
            vec![
                "--color",
                "never",
                "key",
                "--json",
                "revoke",
                "--out",
                "rev.json",
                "--target-key",
                &valid_key_id,
            ],
            vec!["key", "attest-oidc", "--out", "attest.json"],
            vec![
                "--quiet",
                "key",
                "attest-oidc",
                "--out",
                "attest.json",
                "--timestamp-token",
                "ts.der",
            ],
            // Subcommand help and usage errors
            vec!["sign", "--help"],
            vec!["sign", "-h"],
            vec!["verify", "--help"],
            vec!["inspect", "--help"],
            vec!["key", "--help"],
            vec!["key", "-h"],
            vec!["key", "rotate", "--help"],
            vec!["key", "revoke", "--help"],
            vec!["key", "attest-oidc", "--help"],
            vec!["setup-ci", "--help"],
            vec!["keygen", "--help"],
            vec!["git-signer", "--help"],
            vec!["sign"],
            vec!["sign", "--no-such-flag", "f"],
            vec!["sign", "--version"],
            vec!["verify", "f"],
            vec!["inspect"],
            vec!["key", "bogus"],
            vec!["key", "--unknown"],
            vec!["key", "rotate"],
            vec!["setup-ci"],
            vec!["keygen"],
        ];

        for args in &cases {
            assert_parse_matches_full_cli(args);
        }
    }
}
