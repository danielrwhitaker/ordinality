//! Integration tests for zero-dependency ANSI styling, unique prefix
//! highlighting, relative timestamps, and pager/BrokenPipe safety.

use std::fs;
use std::process::Stdio;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

/// Strips ANSI CSI SGR sequences (`\x1b[...m`) so styled output can be compared
/// against plain output for byte-exact text equivalence.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn setup_repo(name: &str) -> OrdHarness {
    let ord = OrdHarness::new(name);
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("hello.txt"), b"alpha\nbeta\ngamma\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "first change"]);
    assert_eq!(save1.status.code(), Some(0), "{}", stderr(&save1));

    fs::write(
        ord.work().join("hello.txt"),
        b"alpha\nbeta updated\ngamma\n",
    )
    .unwrap();
    let save2 = ord.run_in_process(["save", "-m", "second change"]);
    assert_eq!(save2.status.code(), Some(0), "{}", stderr(&save2));

    // Leave a working-copy modification for `ord status`.
    fs::write(
        ord.work().join("hello.txt"),
        b"alpha\nbeta updated\ngamma\ndelta\n",
    )
    .unwrap();
    ord
}

#[test]
fn color_always_emits_ansi_and_never_or_no_color_emits_zero_escapes() {
    let ord = setup_repo("presentation-color");

    // Record an agent run so `agent list` and `agent show` have output (cross-platform).
    let bin = pqvcs_cli_test_support::binary();
    let bin_str = bin.to_str().unwrap();
    let agent = ord.run(["agent", "--", bin_str, "version"]);
    assert_eq!(agent.status.code(), Some(0), "{}", stderr(&agent));

    let list_plain = ord.run_in_process(["--color=never", "agent", "list"]);
    assert_eq!(list_plain.status.code(), Some(0), "{}", stderr(&list_plain));
    let run_prefix = stdout(&list_plain)
        .lines()
        .nth(1)
        .and_then(|line| line.split_whitespace().next())
        .unwrap()
        .to_owned();

    let commands: Vec<Vec<&str>> = vec![
        vec!["log"],
        vec!["log", "--no-graph"],
        vec!["log", "--ops"],
        vec!["status"],
        vec!["diff"],
        vec!["diff", "--stat"],
        vec!["blame", "hello.txt"],
        vec!["file", "search", "alpha"],
        vec!["verify"],
        vec!["who"],
        vec!["who", "hello.txt"],
        vec!["agent", "list"],
        vec!["agent", "show", &run_prefix],
    ];

    for cmd_args in commands {
        let mut always_args = vec!["--color=always", "--time=utc"];
        always_args.extend(&cmd_args);
        let colored = ord.run_in_process(&always_args);
        assert_eq!(
            colored.status.code(),
            Some(0),
            "colored {:?} failed: {}",
            cmd_args,
            stderr(&colored)
        );
        assert!(
            colored.stdout.contains(&0x1b),
            "expected ANSI escapes in `{:?}`: {:?}",
            cmd_args,
            stdout(&colored)
        );

        let mut never_args = vec!["--color=never", "--time=utc"];
        never_args.extend(&cmd_args);
        let plain = ord.run_in_process(&never_args);
        assert_eq!(
            plain.status.code(),
            Some(0),
            "plain {:?} failed: {}",
            cmd_args,
            stderr(&plain)
        );
        assert!(
            !plain.stdout.contains(&0x1b),
            "unexpected ANSI escape in `--color=never {:?}`",
            cmd_args
        );

        // Stripping ANSI from colored output must match plain output byte-for-byte.
        assert_eq!(
            strip_ansi(&stdout(&colored)),
            stdout(&plain),
            "ANSI-stripped text diverged for `{:?}`",
            cmd_args
        );

        // NO_COLOR=1 with auto color must emit zero 0x1b bytes even with CLICOLOR_FORCE=1.
        let mut no_color_cmd = ord.command(&cmd_args);
        no_color_cmd
            .env("NO_COLOR", "1")
            .env("CLICOLOR_FORCE", "1")
            .env("TERM", "xterm-256color");
        let no_color = no_color_cmd.output().unwrap();
        assert_eq!(no_color.status.code(), Some(0));
        assert!(
            !no_color.stdout.contains(&0x1b),
            "unexpected ANSI escape under NO_COLOR=1 for `{:?}`",
            cmd_args
        );
    }
}

#[test]
fn unique_prefix_highlighting_splits_change_and_revision_ids() {
    let ord = setup_repo("presentation-prefixes");

    let log_out = ord.run_in_process(["--color=always", "--time=utc", "log"]);
    assert_eq!(log_out.status.code(), Some(0), "{}", stderr(&log_out));
    let log_text = stdout(&log_out);
    // Bold magenta unique prefix followed by dim suffix for Change_IDs.
    assert!(log_text.contains("\x1b[1;35m"), "{log_text:?}");
    assert!(log_text.contains("\x1b[0m\x1b[2m"), "{log_text:?}");
    // Bold blue unique prefix for Revisions.
    assert!(log_text.contains("\x1b[1;34m"), "{log_text:?}");

    let status_out = ord.run_in_process(["--color=always", "status"]);
    assert_eq!(status_out.status.code(), Some(0), "{}", stderr(&status_out));
    let status_text = stdout(&status_out);
    assert!(status_text.contains("\x1b[1;35m"), "{status_text:?}");
    assert!(status_text.contains("\x1b[1;34m"), "{status_text:?}");
    assert!(status_text.contains("\x1b[0m\x1b[2m"), "{status_text:?}");
}

#[test]
fn relative_and_utc_time_flags_format_timestamps_appropriately() {
    let ord = setup_repo("presentation-time");

    let rel = ord.run_in_process(["--color=never", "--time=relative", "log"]);
    assert_eq!(rel.status.code(), Some(0), "{}", stderr(&rel));
    let rel_text = stdout(&rel);
    assert!(
        rel_text.contains("just now"),
        "expected relative timestamp in `ord log --time=relative`: {rel_text}"
    );
    assert!(
        !rel_text.contains("T") || !rel_text.contains("Z "),
        "unexpected UTC timestamp in relative log: {rel_text}"
    );

    let utc = ord.run_in_process(["--color=never", "--time=utc", "log"]);
    assert_eq!(utc.status.code(), Some(0), "{}", stderr(&utc));
    let utc_text = stdout(&utc);
    assert!(
        utc_text.contains("Z "),
        "expected UTC RFC 3339 timestamp in `ord log --time=utc`: {utc_text}"
    );
}

#[test]
fn json_output_is_byte_identical_under_color_always_clicolor_force_and_pager() {
    let ord = setup_repo("presentation-json");

    let json_commands: Vec<Vec<&str>> = vec![
        vec!["version", "--json"],
        vec!["verify", "--json"],
        vec!["file", "annotate", "--json", "hello.txt"],
        vec!["file", "search", "--json", "alpha"],
        vec!["agent", "list", "--json"],
    ];

    for cmd_args in json_commands {
        let plain = ord.run_in_process(&cmd_args);
        assert_eq!(
            plain.status.code(),
            Some(0),
            "plain json {:?} failed: {}",
            cmd_args,
            stderr(&plain)
        );

        let mut forced_args = vec!["--color=always", "--time=relative"];
        forced_args.extend(&cmd_args);
        let mut forced_cmd = ord.command(&forced_args);
        forced_cmd
            .env("CLICOLOR_FORCE", "1")
            .env("TERM", "xterm-256color")
            .env("PAGER", "cat")
            .env("ORD_PAGER", "/nonexistent-pager-should-never-run")
            .env_remove("NO_COLOR");
        let forced = forced_cmd.output().unwrap();
        assert_eq!(forced.status.code(), Some(0));
        assert_eq!(
            forced.stdout, plain.stdout,
            "JSON stdout changed for {:?}",
            cmd_args
        );
        assert_eq!(
            forced.stderr, plain.stderr,
            "JSON stderr changed for {:?}",
            cmd_args
        );
        assert!(!forced.stdout.contains(&0x1b));
        assert!(!forced.stderr.contains(&0x1b));
    }
}

#[test]
fn untrusted_escape_bytes_are_escaped_before_ansi_wrapping() {
    let ord = setup_repo("presentation-escape");

    // Save a change with raw ESC control bytes in its description.
    let save = ord.run_in_process(["save", "-m", "bad\x1b[31mred"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    let log_out = ord.run_in_process(["--color=always", "log"]);
    assert_eq!(log_out.status.code(), Some(0), "{}", stderr(&log_out));
    let text = stdout(&log_out);
    assert!(
        text.contains("bad\\x1b[31mred"),
        "expected escaped description in colored log: {text:?}"
    );
    assert!(
        !text.contains("bad\x1b[31mred"),
        "raw untrusted escape sequence leaked into colored log: {text:?}"
    );
}

#[test]
fn broken_pipe_and_unavailable_pager_exit_cleanly() {
    let ord = setup_repo("presentation-pipe");

    // Unavailable PAGER with --no-pager or piped stdout still succeeds cleanly.
    let mut unavailable_pager = ord.command(["log"]);
    unavailable_pager
        .env("ORD_PAGER", "/nonexistent-ord-pager")
        .env("PAGER", "/nonexistent-pager");
    let out = unavailable_pager.output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(!out.stdout.is_empty());

    // Closing the read end of stdout before the child finishes must exit cleanly (no BrokenPipe panic).
    let mut child = ord
        .command(["log", "--color=never"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected clean exit on BrokenPipe, stderr: {}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("panic"),
        "unexpected panic on BrokenPipe: {}",
        stderr(&output)
    );
}

#[test]
fn clap_typo_suggestions_exit_2_and_respect_color_suppression() {
    let ord = OrdHarness::new("presentation-clap-suggestions");

    // Plain piped stderr: exits 2, suggests `status`, zero ANSI escapes.
    let typo = ord.run(["stauts"]);
    assert_eq!(typo.status.code(), Some(2));
    let typo_err = stderr(&typo);
    assert!(
        typo_err.contains("status"),
        "expected `status` suggestion in stderr: {typo_err:?}"
    );
    assert!(
        !typo.stderr.contains(&0x1b),
        "unexpected ANSI escape on non-TTY stderr: {typo_err:?}"
    );

    // Explicit --color=always emits ANSI styling on clap parse errors.
    let colored = ord.run(["--color=always", "stauts"]);
    assert_eq!(colored.status.code(), Some(2));
    assert!(
        stderr(&colored).contains("status"),
        "expected `status` suggestion in colored stderr: {:?}",
        stderr(&colored)
    );
    assert!(
        colored.stderr.contains(&0x1b),
        "expected ANSI escapes with --color=always: {:?}",
        stderr(&colored)
    );

    // --color never, NO_COLOR=1, and TERM=dumb disable ANSI escapes even with CLICOLOR_FORCE.
    let never = ord
        .command(["--color", "never", "stauts"])
        .env("CLICOLOR_FORCE", "1")
        .output()
        .unwrap();
    assert_eq!(never.status.code(), Some(2));
    assert!(!never.stderr.contains(&0x1b));

    let no_color = ord
        .command(["stauts"])
        .env("NO_COLOR", "1")
        .env("CLICOLOR_FORCE", "1")
        .output()
        .unwrap();
    assert_eq!(no_color.status.code(), Some(2));
    assert!(!no_color.stderr.contains(&0x1b));

    let dumb = ord
        .command(["stauts"])
        .env("TERM", "dumb")
        .env("CLICOLOR_FORCE", "1")
        .output()
        .unwrap();
    assert_eq!(dumb.status.code(), Some(2));
    assert!(!dumb.stderr.contains(&0x1b));
}

#[test]
fn completions_command_generates_scripts_for_all_four_shells() {
    let ord = OrdHarness::new("presentation-completions");

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = ord.run(["completions", shell]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "ord completions {shell} failed: {}",
            stderr(&out)
        );
        assert!(out.stderr.is_empty(), "unexpected stderr for {shell}");
        let script = stdout(&out);
        assert!(!script.trim().is_empty(), "empty script for {shell}");
        for expected in ["status", "diff", "completions", "config", "git"] {
            assert!(
                script.contains(expected),
                "{shell} completion script missing `{expected}`"
            );
        }
        let expected_global = if shell == "fish" {
            "-l no-pager"
        } else {
            "--no-pager"
        };
        assert!(
            script.contains(expected_global),
            "{shell} completion script missing `{expected_global}`"
        );

        #[cfg(unix)]
        if shell == "bash" {
            let mut child = std::process::Command::new("bash")
                .arg("-n")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            {
                use std::io::Write;
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(script.as_bytes())
                    .unwrap();
            }
            let check = child.wait_with_output().unwrap();
            assert!(
                check.status.success(),
                "bash -n rejected generated completion script: {}",
                stderr(&check)
            );
        }
    }
}

#[test]
fn alias_expansion_works_after_all_five_global_flags() {
    let ord = setup_repo("presentation-alias-globals");

    let set = ord.run(["config", "set", "--local", "alias.st", "status"]);
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));

    for args in [
        &["--no-pager", "st"][..],
        &["--color", "never", "st"],
        &["--color=always", "st"],
        &["--time", "utc", "st"],
        &["--time=relative", "st"],
        &[
            "-C",
            ".",
            "--no-pager",
            "--color=never",
            "--time",
            "utc",
            "st",
        ],
        &["-R", ".", "--no-pager", "--color", "always", "st"],
    ] {
        let out = ord.run(args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "ord {args:?} failed: {}",
            stderr(&out)
        );
        let text = strip_ansi(&stdout(&out));
        assert!(
            text.contains("hello.txt"),
            "expected status output for ord {args:?}, got: {text:?}"
        );
    }

    let always = ord.run(["--color=always", "st"]);
    assert!(
        always.stdout.contains(&0x1b),
        "expected --color=always forwarded through alias"
    );
    let never = ord.run(["--color", "never", "st"]);
    assert!(
        !never.stdout.contains(&0x1b),
        "expected --color never forwarded through alias"
    );
}

#[test]
fn styled_stderr_errors_and_warnings_respect_color_and_json_rules() {
    // 1. Runtime error outside a repository: styled under --color=always / CLICOLOR_FORCE,
    // plain under non-TTY default, --color=never, NO_COLOR, TERM=dumb, and --json.
    let outside = OrdHarness::new("presentation-stderr-errors");

    let colored_err = outside.run(["--color=always", "status"]);
    assert_eq!(colored_err.status.code(), Some(1));
    assert!(
        stderr(&colored_err).starts_with("\x1b[1;31mord:\x1b[0m "),
        "expected bold-red `ord:` prefix, got: {:?}",
        stderr(&colored_err)
    );

    let forced_err = outside
        .command(["status"])
        .env("CLICOLOR_FORCE", "1")
        .output()
        .unwrap();
    assert_eq!(forced_err.status.code(), Some(1));
    assert!(
        stderr(&forced_err).starts_with("\x1b[1;31mord:\x1b[0m "),
        "expected bold-red `ord:` prefix with CLICOLOR_FORCE, got: {:?}",
        stderr(&forced_err)
    );

    for (args, env_pair) in [
        (&["status"][..], None),
        (
            &["--color", "never", "status"],
            Some(("CLICOLOR_FORCE", "1")),
        ),
        (&["status"], Some(("NO_COLOR", "1"))),
        (&["status"], Some(("TERM", "dumb"))),
    ] {
        let mut cmd = outside.command(args);
        if let Some((k, v)) = env_pair {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).starts_with("ord: "),
            "expected plain `ord:` prefix for {args:?}/{env_pair:?}, got: {:?}",
            stderr(&out)
        );
        assert!(
            !out.stderr.contains(&0x1b),
            "unexpected ANSI escape in stderr for {args:?}/{env_pair:?}: {:?}",
            stderr(&out)
        );
    }

    // --json error must emit valid JSON with zero ANSI bytes even under --color=always & CLICOLOR_FORCE.
    let json_err = outside
        .command(["--color=always", "status", "--json"])
        .env("CLICOLOR_FORCE", "1")
        .output()
        .unwrap();
    assert_eq!(json_err.status.code(), Some(1));
    assert!(
        !json_err.stderr.contains(&0x1b),
        "unexpected ANSI escape in --json error stderr: {:?}",
        stderr(&json_err)
    );
    let json_text = stderr(&json_err);
    assert!(
        json_text.trim().starts_with('{')
            && json_text.trim().ends_with('}')
            && json_text.contains("\"ok\":false"),
        "expected JSON error payload, got: {json_text:?}"
    );

    // 2. Runtime warning (`ord save --no-verify`): styled bold-yellow under --color=always,
    // plain with zero ANSI bytes under non-TTY default and --color=never.
    let repo = setup_repo("presentation-stderr-warnings");

    let colored_warn = repo.run([
        "--color=always",
        "save",
        "-m",
        "colored warning",
        "--allow-empty",
        "--no-verify",
    ]);
    assert_eq!(
        colored_warn.status.code(),
        Some(0),
        "{}",
        stderr(&colored_warn)
    );
    assert!(
        stderr(&colored_warn)
            .contains("\x1b[1;33mord: warning:\x1b[0m skipping pre-save hooks (--no-verify)"),
        "expected bold-yellow `ord: warning:` prefix, got: {:?}",
        stderr(&colored_warn)
    );

    let plain_warn = repo.run([
        "--color=never",
        "save",
        "-m",
        "plain warning",
        "--allow-empty",
        "--no-verify",
    ]);
    assert_eq!(plain_warn.status.code(), Some(0), "{}", stderr(&plain_warn));
    assert!(
        stderr(&plain_warn).contains("ord: warning: skipping pre-save hooks (--no-verify)"),
        "expected plain `ord: warning:` prefix, got: {:?}",
        stderr(&plain_warn)
    );
    assert!(
        !plain_warn.stderr.contains(&0x1b),
        "unexpected ANSI escape in plain warning: {:?}",
        stderr(&plain_warn)
    );
}

fn assert_broken_pipe_exits_zero<I, S>(ord: &OrdHarness, args: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let args_vec: Vec<std::ffi::OsString> = args
        .into_iter()
        .map(|s| s.as_ref().to_os_string())
        .collect();
    let mut child = ord
        .command(&args_vec)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected clean exit on BrokenPipe for {:?}, stderr: {}",
        args_vec,
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("panic"),
        "unexpected panic on BrokenPipe for {:?}: {}",
        args_vec,
        stderr(&output)
    );
}

#[test]
fn audited_commands_exit_zero_on_broken_pipe() {
    let ord = setup_repo("presentation-pipe-all");

    // ord gc
    assert_broken_pipe_exits_zero(&ord, ["gc", "-n"]);
    assert_broken_pipe_exits_zero(&ord, ["gc", "-n", "--json"]);

    // ord hosted status
    assert_broken_pipe_exits_zero(&ord, ["hosted", "status"]);
    assert_broken_pipe_exits_zero(&ord, ["hosted", "status", "--json"]);

    // ord hosted preview
    let hex16 = "11".repeat(16);
    let hex48 = "22".repeat(48);
    let preview_args = vec![
        "hosted".to_owned(),
        "preview".to_owned(),
        "--team".to_owned(),
        hex16.clone(),
        "--authority-journal".to_owned(),
        hex16.clone(),
        "--target-log".to_owned(),
        hex16,
        "--target".to_owned(),
        "refs/heads/main".to_owned(),
        "--trusted-policy-publisher".to_owned(),
        hex48.clone(),
        "--witness-roster-digest".to_owned(),
        hex48,
        "--grant".to_owned(),
        "enrolled-reader".to_owned(),
        "--transfer".to_owned(),
        "policy-distribution".to_owned(),
        "--evidence".to_owned(),
        "enrollment-metadata".to_owned(),
        "--retention-ms".to_owned(),
        "30000".to_owned(),
        "--cancellation-export-ms".to_owned(),
        "5000".to_owned(),
    ];
    assert_broken_pipe_exits_zero(&ord, &preview_args);

    // ord proof create & ord proof verify
    let proof_path = ord.work().join("pipe-test.ocp");
    let proof_path_str = proof_path.to_str().unwrap().to_owned();
    assert_broken_pipe_exits_zero(&ord, ["proof", "create", "-o", &proof_path_str]);
    assert!(proof_path.exists(), "proof bundle should be written");
    assert_broken_pipe_exits_zero(
        &ord,
        [
            "proof",
            "verify",
            &proof_path_str,
            "--repo",
            ord.work().to_str().unwrap(),
        ],
    );

    // ord rehearse inventory & pairs
    assert_broken_pipe_exits_zero(&ord, ["rehearse", "inventory"]);
    assert_broken_pipe_exits_zero(&ord, ["rehearse", "pairs"]);
}

#[test]
fn global_quiet_suppresses_human_stdout_preserves_stderr_errors_and_conflicts_with_json() {
    let ord = setup_repo("presentation-quiet");

    for args in [
        &["-q", "version"][..],
        &["-q", "status"],
        &["-q", "log"],
        &["-q", "verify"],
        &["-q", "gc", "-n"],
        &["-q", "hosted", "status"],
        &["status", "--quiet"],
    ] {
        let out = ord.run(args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "quiet {:?} failed: {}",
            args,
            stderr(&out)
        );
        assert!(
            out.stdout.is_empty(),
            "expected empty stdout for quiet {:?}, got: {:?}",
            args,
            stdout(&out)
        );
    }

    // Errors still write to stderr when -q is active.
    let err_out = ord.run(["-q", "log", "-r", "nonexistent_rev_xyz"]);
    assert_ne!(err_out.status.code(), Some(0));
    assert!(
        !err_out.stderr.is_empty(),
        "expected stderr error output even under -q"
    );

    // -q conflicts with --json (exit code 2).
    let conflict = ord.run(["-q", "verify", "--json"]);
    assert_eq!(
        conflict.status.code(),
        Some(2),
        "expected exit 2 for -q + --json, stderr: {}",
        stderr(&conflict)
    );
}

#[test]
fn verify_and_provenance_json_embed_tail_warnings_with_empty_stderr() {
    let ord = setup_repo("presentation-json-warnings");

    // Append a torn 6-byte tail to .ord/oplog to trigger tail_warning().
    let oplog = ord.work().join(".ord").join("oplog");
    let mut bytes = fs::read(&oplog).unwrap();
    bytes.extend_from_slice(&[0, 0, 1, 0, 7, 7]);
    fs::write(&oplog, bytes).unwrap();

    // ord verify --json
    let verify_out = ord.run(["verify", "--json"]);
    assert_eq!(
        verify_out.status.code(),
        Some(0),
        "verify --json failed: {}",
        stderr(&verify_out)
    );
    assert!(
        verify_out.stderr.is_empty(),
        "expected empty stderr for verify --json, got: {}",
        stderr(&verify_out)
    );
    let verify_text = stdout(&verify_out);
    assert!(
        verify_text.contains(
            "\"warnings\":[\"the operation log ends in an unfinished operation of 6 bytes"
        ),
        "expected tail warning in verify --json payload: {verify_text}"
    );

    // ord provenance @ --json
    let prov_out = ord.run(["provenance", "@", "--json"]);
    assert_eq!(
        prov_out.status.code(),
        Some(0),
        "provenance --json failed: {}",
        stderr(&prov_out)
    );
    assert!(
        prov_out.stderr.is_empty(),
        "expected empty stderr for provenance --json, got: {}",
        stderr(&prov_out)
    );
    let prov_text = stdout(&prov_out);
    assert!(
        prov_text.contains(
            "\"warnings\":[\"the operation log ends in an unfinished operation of 6 bytes"
        ),
        "expected tail warning in provenance --json payload: {prov_text}"
    );

    // Legacy --format json behaves identically
    let prov_legacy = ord.run(["provenance", "@", "--format", "json"]);
    assert_eq!(prov_legacy.status.code(), Some(0));
    assert!(prov_legacy.stderr.is_empty());
    assert_eq!(stdout(&prov_legacy), prov_text);
}
