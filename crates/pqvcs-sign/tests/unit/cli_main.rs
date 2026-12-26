use clap::{Args, Command as ClapCommand, CommandFactory, FromArgMatches};
use pqvcs_sign::cli::{
    build_scoped_command, match_fast_path, parse_cli_from, scan_stage_one, validate_cli, Cli,
    FastPath, KeyChild, KeyDispatch, StageOneMatch, TopCommand,
};
use pqvcs_sign::keys::{KeyArgs, KeyBaseArgs, ProfileArg};
use pqvcs_sign::output::OutputMode;
#[cfg(unix)]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::path::PathBuf;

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
