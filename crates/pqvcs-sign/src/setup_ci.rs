//! `setup-ci` (store a new CI key as a GitHub Actions secret through `gh`) and
//! `keygen` (write a new CI key to a new file). Requirement 4. Task 5.2.
//!
//! The Secret_Key_Text reaches `gh` only on its standard input, written from
//! the `SecretText` buffer itself; it is never in `gh`'s arguments or
//! environment, and `setup-ci` never writes it to disk (Requirement 4.2).

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use clap::Args;
use pqvcs_kernel::crypto::{KeyPair, Profile, SecretText};

use crate::display::escape;
use crate::error::ToolError;
use crate::json;
use crate::keys::{create_private, profile_name, write_key, ProfileArg, SIGNING_KEY_VAR};
use crate::output::OutputMode;
use crate::version::interim_key_note;

/// The Actions secret `setup-ci` writes unless `--secret-name` says otherwise.
pub(crate) const DEFAULT_SECRET_NAME: &str = "PQVCS_SIGNING_KEY";

/// Flags for `pqvcs-sign setup-ci`.
#[derive(Debug, Args)]
pub struct SetupCiArgs {
    /// The GitHub repository, as owner/name.
    #[arg(long, value_name = "OWNER/NAME", value_parser = parse_repo)]
    pub repo: String,
    /// The Actions secret's name (default PQVCS_SIGNING_KEY).
    #[arg(long, value_name = "N", value_parser = parse_secret_name)]
    pub secret_name: Option<String>,
    /// The new key's profile (default: default).
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
    /// Replace an existing secret of the same name. Destroys the old key for good.
    #[arg(long)]
    pub replace: bool,
    /// Print the secret to standard output instead of running gh.
    #[arg(long, conflicts_with_all = ["json", "quiet"])]
    pub print_secret: bool,
}

/// Flags for `pqvcs-sign keygen`.
#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// The new key file. Must not exist.
    #[arg(
        short = 'o',
        long = "output",
        visible_alias = "out",
        value_name = "PATH"
    )]
    pub out: PathBuf,
    /// The new key's profile (default: default).
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// `owner/name`, each part letters, digits, `-`, `_` or `.`, and not starting
/// with `-`, so it can't be read as a `gh` flag.
fn parse_repo(s: &str) -> Result<String, String> {
    let part_ok = |p: &str| {
        !p.is_empty()
            && !p.starts_with('-')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    match s.split_once('/') {
        Some((owner, name)) if part_ok(owner) && part_ok(name) => Ok(s.to_owned()),
        _ => Err("expected owner/name, for example octo-org/octo-repo".to_owned()),
    }
}

/// A GitHub secret name: letters, digits and `_`, not starting with a digit
/// or `GITHUB_`.
fn parse_secret_name(s: &str) -> Result<String, String> {
    let ok = s
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !s.to_ascii_uppercase().starts_with("GITHUB_");
    if ok {
        Ok(s.to_owned())
    } else {
        Err(
            "a secret name has only letters, digits and _, and can't start with a digit or GITHUB_"
                .to_owned(),
        )
    }
}

/// `pqvcs-sign setup-ci`: creates a CI key and stores it as an Actions secret
/// (Requirements 4.1 to 4.5, 4.9, 4.10).
pub fn setup_ci(args: &SetupCiArgs) -> Result<(), ToolError> {
    setup_ci_with_mode(args, OutputMode::Human)
}

/// Like [`setup_ci`], formatting output according to `mode`.
pub(crate) fn setup_ci_with_mode(args: &SetupCiArgs, mode: OutputMode) -> Result<(), ToolError> {
    let name = args.secret_name.as_deref().unwrap_or(DEFAULT_SECRET_NAME);
    let profile = args.profile.map_or(Profile::Default, Profile::from);

    if args.print_secret {
        let (pair, text) = generate(profile)?;
        errln!(
            "warning: the next line on standard output is a private signing key. Anyone who \
             has it can sign as you. Store it only as the CI secret {name}, and don't save it \
             anywhere else."
        );
        // shortcut: stdout's buffer and the terminal's scrollback keep a copy
        // we can't clear; upgrade with the M2 OS keystore.
        let mut out = io::stdout().lock();
        out.write_all(text.as_str().as_bytes())
            .and_then(|()| out.write_all(b"\n"))
            .and_then(|()| out.flush())
            .map_err(|source| ToolError::Io {
                path: PathBuf::from(crate::output::STDOUT_PATH),
                source,
            })?;
        drop(out);
        print_created(&pair, &format!("Print it into the CI secret {name}."), true)?;
        print_readme_line(&pair, true)?;
        return Ok(());
    }

    // Names only, before any key exists (Requirement 4.9).
    let listed = gh_output(&[
        "secret", "list", "--repo", &args.repo, "--app", "actions", "--json", "name", "--jq",
        ".[].name",
    ])?;
    let exists = listed
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case(name));
    if exists && !args.replace {
        return Err(ToolError::SecretExists {
            name: name.to_owned(),
        });
    }

    let (pair, text) = generate(profile)?;
    // On failure `text` and `pair` drop here, so the key is gone (Requirement 4.4).
    gh_set_secret(name, &args.repo, &text)?;
    drop(text);

    match mode {
        OutputMode::Human => {
            print_created(
                &pair,
                &format!(
                    "Saved it as the GitHub Actions secret {name} in {}.",
                    args.repo
                ),
                false,
            )?;
            if exists {
                outln!(
                    "The old key in {name} is gone for good. Tell your users to pin the new Key_ID \
                     instead of the old one, or use `pqvcs-sign key rotate` / `pqvcs-sign key revoke` \
                     before replacing a key to publish a signed revocation manifest."
                );
            }
            print_readme_line(&pair, false)?;
            Ok(())
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let key_id = hex::encode(pair.key_id().as_bytes());
            let alg = escape(pair.alg().id());
            let note = interim_key_note(pair.alg());
            json::write_success_stream("setup-ci", |w| {
                w.object(|obj| {
                    obj.field_str("key_id", &key_id);
                    obj.field_str("profile", profile_name(pair.profile()));
                    obj.field_str("algorithm", &alg);
                    obj.field_str("repo", &args.repo);
                    obj.field_str("secret_name", name);
                    obj.field_bool("replaced", exists);
                    obj.field_opt_str("interim_note", note.as_deref());
                });
            })
        }
    }
}

/// `pqvcs-sign keygen`: writes a new CI key to a new file (Requirement 4.8),
/// mode 0600 on Unix. Never replaces a file.
pub fn keygen(args: &KeygenArgs) -> Result<(), ToolError> {
    keygen_with_mode(args, OutputMode::Human)
}

/// Like [`keygen`], formatting output according to `mode`.
pub(crate) fn keygen_with_mode(args: &KeygenArgs, mode: OutputMode) -> Result<(), ToolError> {
    let profile = args.profile.map_or(Profile::Default, Profile::from);
    let (pair, text) = generate(profile)?;
    let path = &args.out;
    let mut file = create_private(path).map_err(|source| {
        if source.kind() == io::ErrorKind::AlreadyExists {
            ToolError::KeyStore {
                path: path.clone(),
                reason: "already exists; keygen never replaces a file",
            }
        } else {
            ToolError::Io {
                path: path.clone(),
                source,
            }
        }
    })?;
    if let Err(source) = write_key(&mut file, &text) {
        drop(file);
        // The file is the one this run just created, so removing it deletes
        // nobody's key.
        let _ = std::fs::remove_file(path);
        return Err(ToolError::Io {
            path: path.clone(),
            source,
        });
    }
    match mode {
        OutputMode::Human => print_created(
            &pair,
            &format!(
                "Wrote it to {}. Pass it to pqvcs-sign in {SIGNING_KEY_VAR} or with --key-file.",
                path.display()
            ),
            false,
        ),
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let key_id = hex::encode(pair.key_id().as_bytes());
            let alg = escape(pair.alg().id());
            let path_str = path.display().to_string();
            let note = interim_key_note(pair.alg());
            json::write_success_stream("keygen", |w| {
                w.object(|obj| {
                    obj.field_str("key_id", &key_id);
                    obj.field_str("profile", profile_name(pair.profile()));
                    obj.field_str("algorithm", &alg);
                    obj.field_str("path", &path_str);
                    obj.field_opt_str("interim_note", note.as_deref());
                });
            })
        }
    }
}

fn generate(profile: Profile) -> Result<(KeyPair, SecretText), ToolError> {
    let (pair, secret) = KeyPair::generate_exportable(profile)?;
    let text = secret.to_text()?;
    Ok((pair, text))
}

/// `Created CI signing key <Key_ID> (<profile label>)`, then `then`, and the
/// Interim_Build note when it applies; on standard error if `to_stderr`.
fn print_created(pair: &KeyPair, then: &str, to_stderr: bool) -> Result<(), ToolError> {
    let mut text = format!(
        "Created CI signing key {} ({} profile, {})\n{then}",
        hex::encode(pair.key_id().as_bytes()),
        profile_name(pair.profile()),
        escape(pair.alg().id())
    );
    if let Some(note) = interim_key_note(pair.alg()) {
        text.push('\n');
        text.push_str(&note);
    }
    if to_stderr {
        errln!("{text}");
    } else {
        outln!("{text}");
    }
    Ok(())
}

/// The ready-to-paste README line (Requirement 4.3).
fn print_readme_line(pair: &KeyPair, to_stderr: bool) -> Result<(), ToolError> {
    let id = hex::encode(pair.key_id().as_bytes());
    let text = format!(
        "Add this line to your README or SECURITY.md:\n  Release files are signed by key {id}. \
         Check one with: pqvcs-sign verify <file> --key {id}"
    );
    if to_stderr {
        errln!("{text}");
    } else {
        outln!("{text}");
    }
    Ok(())
}

/// A `gh` command with no signing key in its environment.
fn gh(args: &[&str]) -> Command {
    let mut cmd = Command::new("gh");
    cmd.args(args)
        .env_remove(SIGNING_KEY_VAR)
        .env_remove("INPUT_KEY");
    cmd
}

fn gh_start_error(e: &io::Error) -> ToolError {
    if e.kind() == io::ErrorKind::NotFound {
        ToolError::Gh(
            "gh is not installed: install GitHub CLI (https://cli.github.com) and run \
             `gh auth login`, or use --print-secret"
                .to_owned(),
        )
    } else {
        ToolError::Gh(format!("could not run gh: {e}"))
    }
}

/// `gh`'s failure: what it ran, its exit status and its standard error.
fn gh_failed(what: &str, status: std::process::ExitStatus, stderr: &[u8]) -> ToolError {
    let detail = String::from_utf8_lossy(stderr);
    let detail = detail.trim();
    ToolError::Gh(if detail.is_empty() {
        format!("{what} failed ({status}); is gh signed in (`gh auth status`)?")
    } else {
        format!("{what} failed ({status}): {detail}")
    })
}

/// Runs `gh` with no standard input and returns its standard output.
fn gh_output(args: &[&str]) -> Result<String, ToolError> {
    let out = gh(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| gh_start_error(&e))?;
    if !out.status.success() {
        return Err(gh_failed("gh secret list", out.status, &out.stderr));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `gh secret set <name> --repo <repo> --app actions`, with the secret on
/// standard input only.
fn gh_set_secret(name: &str, repo: &str, text: &SecretText) -> Result<(), ToolError> {
    let mut child = gh(&["secret", "set", name, "--repo", repo, "--app", "actions"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| gh_start_error(&e))?;
    let written = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(text.as_str().as_bytes()),
        None => Err(io::Error::other("no pipe to gh")),
    };
    // Standard input is closed here, so gh sees the end of the secret.
    let out = child.wait_with_output().map_err(|e| gh_start_error(&e))?;
    if !out.status.success() {
        // gh never echoes standard input, but never show the secret anyway.
        let secret = text.as_str().as_bytes();
        let stderr = if !secret.is_empty() && out.stderr.windows(secret.len()).any(|w| w == secret)
        {
            b"(gh's output withheld)".to_vec()
        } else {
            out.stderr
        };
        return Err(gh_failed("gh secret set", out.status, &stderr));
    }
    written.map_err(|e| ToolError::Gh(format!("could not send the secret to gh: {e}")))
}
