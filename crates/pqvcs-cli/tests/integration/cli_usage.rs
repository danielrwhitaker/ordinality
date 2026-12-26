//! Exit statuses that hold for every build of `ord` (Requirement 18.1): usage
//! errors exit 2, and a command run outside any repository fails with 1.

use pqvcs_cli_test_support::OrdHarness;

#[test]
fn usage_errors_exit_2() {
    let ord = OrdHarness::shared("usage");
    for args in [
        &[][..],
        &["no-such-command"],
        &["status", "--no-such-flag"],
        &["undo", "--op", "a", "--run", "b"],
        &["undo", "--op", "a", "--revision", "b"],
        &["undo", "--run", "a", "--revision", "b"],
        &["undo", "--parent", "1"],
        &["undo", "--run", "a", "--parent", "1"],
        &["undo", "--yes"],
        &["agent", "--hours", "x", "--", "true"],
        &["agent", "--name", "a"],
        &["log", "--ops", "-r", "main"],
        &["log", "--ops", "a.txt"],
        &["who", "-r", "main"],
        &["who", "-n", "1"],
    ] {
        let out = ord.run(args);
        assert_eq!(out.status.code(), Some(2), "ord {args:?}");
    }
}

#[test]
fn proof_verify_usage_errors_exit_64_without_verdict_json() {
    let ord = OrdHarness::new("proof-verify-usage");
    for args in [
        &["proof", "verify"][..],
        &["proof", "verify", "--json"],
        &["proof", "verify", "--unknown-flag"],
        &["proof", "verify", "bundle.ocp", "--unknown-flag"],
        &["-C", ".", "proof", "verify", "--unknown-flag"],
    ] {
        let out = ord.run(args);
        assert_eq!(out.status.code(), Some(64), "ord {args:?}");
        assert!(
            out.stdout.is_empty(),
            "ord {args:?} wrote unexpected stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            !out.stderr.is_empty(),
            "ord {args:?} should write usage text to stderr"
        );
    }

    let help = ord.run(["proof", "verify", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(!help.stdout.is_empty());
    assert!(help.stderr.is_empty());
}

#[test]
fn commands_outside_a_repository_exit_1() {
    let ord = OrdHarness::new("no-repo");
    for args in [
        &["status"][..],
        &["save", "-m", "x", "--allow-empty"],
        &["restore", "--from", "@-", "a"],
        &["undo"],
        &["undo", "--op", "abcdef"],
        &["undo", "--run", "abcd", "--yes"],
        &["undo", "--revision", "@-", "--yes"],
        &["log", "-n", "3", "--ops"],
        &["who", "a"],
        &["verify"],
        &["git", "mapping"],
        &["agent", "--name", "a", "--hours", "2", "--", "true"],
    ] {
        let out = ord.run(args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(!out.stderr.is_empty(), "ord {args:?} says why");
    }
    // Nothing was created anywhere.
    for sub in ["work", "device-keys", "sign-keys"] {
        let entries = std::fs::read_dir(ord.dir().join(sub)).unwrap().count();
        assert_eq!(entries, 0, "{sub} stays empty");
    }
}

#[test]
fn fast_path_commands_preserve_stdout_stderr_and_exit_codes() {
    let ord = OrdHarness::shared("fast-path");

    // Version fast paths work outside any repository.
    let v_text = ord.run(["version"]);
    assert_eq!(v_text.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&v_text.stdout),
        format!("ord {} (Ordinality)\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(v_text.stderr.is_empty());

    for flag_args in [
        &["--version"][..],
        &["-V"],
        &["-C", ".", "--version"],
        &["-C", ".", "-V"],
    ] {
        let out = ord.run(flag_args);
        assert_eq!(out.status.code(), Some(0), "ord {flag_args:?}");
        assert_eq!(out.stdout, v_text.stdout, "ord {flag_args:?}");
        assert!(out.stderr.is_empty(), "ord {flag_args:?}");
    }

    // -V is not propagated to subcommands.
    let sub_v = ord.run(["status", "-V"]);
    assert_eq!(sub_v.status.code(), Some(2));

    let v_json = ord.run(["version", "--json"]);
    assert_eq!(v_json.status.code(), Some(0));
    let v_json_str = String::from_utf8_lossy(&v_json.stdout);
    assert!(
        v_json_str.contains("\"command\":\"version\""),
        "{v_json_str}"
    );
    assert!(
        v_json_str.contains("\"product\":\"Ordinality\""),
        "{v_json_str}"
    );
    assert!(v_json.stderr.is_empty());

    // -C / -R validation still runs when passed with `version`.
    let v_with_valid_c = ord.run(["-C", ".", "version"]);
    assert_eq!(v_with_valid_c.status.code(), Some(0));
    assert_eq!(v_with_valid_c.stdout, v_text.stdout);
    assert!(v_with_valid_c.stderr.is_empty());

    for bad_args in [
        &["-C", "no-such-dir", "version"][..],
        &["-R", "no-such-dir", "version"],
    ] {
        let out = ord.run(bad_args);
        assert_eq!(out.status.code(), Some(1), "ord {bad_args:?}");
        assert!(!out.stderr.is_empty(), "ord {bad_args:?}");
    }

    // Fast-path JSON error envelopes outside a repository.
    for (args, expected_cmd) in [
        (&["config", "list", "--json"][..], "config list"),
        (&["config", "path", "--json"][..], "config path"),
    ] {
        let out = ord.run(args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(out.stdout.is_empty(), "ord {args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(&format!("\"command\":\"{expected_cmd}\""))
                && err.contains("\"ok\":false"),
            "expected JSON error envelope for {args:?}, got: {err}"
        );
    }

    // Help flags fall through to clap and exit 0.
    for help_args in [
        &["--help"][..],
        &["version", "--help"],
        &["config", "--help"],
    ] {
        let out = ord.run(help_args);
        assert_eq!(out.status.code(), Some(0), "ord {help_args:?}");
        assert!(!out.stdout.is_empty(), "ord {help_args:?}");
        assert!(out.stderr.is_empty(), "ord {help_args:?}");
        if help_args == ["--help"] {
            let help_str = String::from_utf8_lossy(&out.stdout);
            assert!(
                help_str.contains("-V, --version"),
                "expected -V, --version in `ord --help`:\n{help_str}"
            );
        }
    }

    // Fast-path status and config commands inside an initialized repository
    // match the clap path (`-C . ...`) byte-for-byte.
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0));

    for (fast_args, clap_args) in [
        (&["version"][..], &["-C", ".", "version"][..]),
        (&["version", "--json"], &["-C", ".", "version", "--json"]),
        (&["status"], &["-C", ".", "status"]),
        (&["config", "list"], &["-C", ".", "config", "list"]),
        (
            &["config", "list", "--json"],
            &["-C", ".", "config", "list", "--json"],
        ),
        (&["config", "path"], &["-C", ".", "config", "path"]),
        (
            &["config", "path", "--json"],
            &["-C", ".", "config", "path", "--json"],
        ),
    ] {
        let fast_out = ord.run(fast_args);
        let clap_out = ord.run(clap_args);
        assert_eq!(fast_out.status.code(), Some(0), "ord {fast_args:?}");
        assert_eq!(
            fast_out.status.code(),
            clap_out.status.code(),
            "exit code mismatch for {fast_args:?}"
        );
        assert_eq!(
            fast_out.stdout, clap_out.stdout,
            "stdout mismatch for {fast_args:?}"
        );
        assert_eq!(
            fast_out.stderr, clap_out.stderr,
            "stderr mismatch for {fast_args:?}"
        );
    }
}

#[test]
fn top_level_and_hosted_help_describe_local_first_preview() {
    let ord = OrdHarness::shared("help-copy");

    let top = ord.run(["--help"]);
    assert_eq!(top.status.code(), Some(0));
    let top_stdout = String::from_utf8_lossy(&top.stdout);
    for needle in [
        "Local-first",
        "Git colocation",
        "coding-agent attribution",
        "offline proof verification",
        "no remote server",
        "daemon",
        "local-only",
    ] {
        assert!(
            top_stdout.contains(needle),
            "expected {needle:?} in `ord --help`:\n{top_stdout}"
        );
    }

    let hosted = ord.run(["hosted", "--help"]);
    assert_eq!(hosted.status.code(), Some(0));
    let hosted_stdout = String::from_utf8_lossy(&hosted.stdout);
    for needle in [
        "local-only",
        "local pins",
        "never contact a remote host",
        "no remote server",
    ] {
        assert!(
            hosted_stdout.contains(needle),
            "expected {needle:?} in `ord hosted --help`:\n{hosted_stdout}"
        );
    }
}

#[test]
fn help_copy_matches_preview_scope_and_subcommands() {
    let ord = OrdHarness::shared("help-copy-subcommands");

    let top_help = ord.run(["--help"]);
    assert_eq!(top_help.status.code(), Some(0));
    let top_text = String::from_utf8_lossy(&top_help.stdout);
    assert!(
        top_text.contains("local-only") && top_text.contains("no remote server"),
        "ord --help must state local-only hosted scope:\n{top_text}"
    );
    assert!(
        top_text.contains("Create, warrant, verify, protect, or show proof bundles"),
        "ord --help must cover all five proof subcommands:\n{top_text}"
    );

    let hosted_help = ord.run(["hosted", "--help"]);
    assert_eq!(hosted_help.status.code(), Some(0));
    let hosted_text = String::from_utf8_lossy(&hosted_help.stdout);
    assert!(
        hosted_text.contains("without contacting a host"),
        "ord hosted --help must state no host contact:\n{hosted_text}"
    );
    assert!(
        hosted_text.contains("Disable the offline local transfer gate"),
        "ord hosted --help must describe disable-sync as offline local gate:\n{hosted_text}"
    );
    assert!(
        hosted_text.contains("Re-enable the offline local transfer gate"),
        "ord hosted --help must describe enable-sync as offline local gate:\n{hosted_text}"
    );

    let proof_help = ord.run(["proof", "--help"]);
    assert_eq!(proof_help.status.code(), Some(0));
    let proof_text = String::from_utf8_lossy(&proof_help.stdout);
    assert!(
        proof_text.contains("Create, warrant, verify, protect, or show proof bundles"),
        "ord proof --help must summarize all five subcommands:\n{proof_text}"
    );
    for sub in ["create", "warrant", "verify", "protect", "show"] {
        assert!(
            proof_text.contains(sub),
            "ord proof --help must list `{sub}`:\n{proof_text}"
        );
    }

    for cmd in [
        "undo",
        "redo",
        "restore",
        "rebase",
        "merge",
        "duplicate",
        "resolve",
    ] {
        let out = ord.run([cmd, "--help"]);
        assert_eq!(out.status.code(), Some(0), "ord {cmd} --help");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !text.contains("reserved for the Git bridge"),
            "ord {cmd} --help must not contain stale Git bridge placeholder:\n{text}"
        );
        assert!(
            text.contains("overrides the Git-operation guard"),
            "ord {cmd} --help must describe --force as overriding the Git-operation guard:\n{text}"
        );
    }
}

#[test]
fn help_describes_network_commands_and_current_flag_contracts() {
    let ord = OrdHarness::shared("help-flag-contracts");

    let top_help = ord.run(["--help"]);
    assert_eq!(top_help.status.code(), Some(0));
    let top_text = String::from_utf8_lossy(&top_help.stdout);
    assert!(
        !top_text.contains("runs entirely locally"),
        "ord --help must not claim it runs entirely locally:\n{top_text}"
    );
    for needle in [
        "ord git fetch",
        "ord git push",
        "ord rehearse --github",
        "commit mappings",
    ] {
        assert!(
            top_text.contains(needle),
            "expected {needle:?} in `ord --help`:\n{top_text}"
        );
    }

    let redo_help = ord.run(["redo", "--help"]);
    assert_eq!(redo_help.status.code(), Some(0));
    let redo_text = String::from_utf8_lossy(&redo_help.stdout);
    assert!(
        !redo_text.contains("reserved for the Git bridge"),
        "ord redo --help must not contain stale Git bridge placeholder:\n{redo_text}"
    );
    assert!(
        redo_text.contains("overrides the Git-operation guard"),
        "ord redo --help must describe --force as overriding the Git-operation guard:\n{redo_text}"
    );

    let log_help = ord.run(["log", "--help"]);
    assert_eq!(log_help.status.code(), Some(0));
    let log_text = String::from_utf8_lossy(&log_help.stdout);
    for needle in ["local branches", "tags", "remote branches"] {
        assert!(
            log_text.contains(needle),
            "expected {needle:?} in `ord log --help`:\n{log_text}"
        );
    }
    assert!(
        !log_text.contains("ASCII DAG graph"),
        "ord log --help must not assume ASCII-only graph in --no-graph:\n{log_text}"
    );

    let proof_help = ord.run(["proof", "--help"]);
    assert_eq!(proof_help.status.code(), Some(0));
    let proof_text = String::from_utf8_lossy(&proof_help.stdout);
    assert!(
        !proof_text.contains("without repository or network access"),
        "ord proof --help must not claim verify runs without repository access:\n{proof_text}"
    );
    for needle in ["--repo", "--object-root"] {
        assert!(
            proof_text.contains(needle),
            "expected {needle:?} in `ord proof --help`:\n{proof_text}"
        );
    }

    let proof_show_help = ord.run(["proof", "show", "--help"]);
    assert_eq!(proof_show_help.status.code(), Some(0));
    let proof_show_text = String::from_utf8_lossy(&proof_show_help.stdout);
    assert!(
        proof_show_text.contains("ordinality.cli.v1"),
        "expected `ordinality.cli.v1` in `ord proof show --help`:\n{proof_show_text}"
    );

    let proof_verify_help = ord.run(["proof", "verify", "--help"]);
    assert_eq!(proof_verify_help.status.code(), Some(0));
    let proof_verify_text = String::from_utf8_lossy(&proof_verify_help.stdout);
    for needle in ["`.ocp`", "ordinality.cli.v1"] {
        assert!(
            proof_verify_text.contains(needle),
            "expected {needle:?} in `ord proof verify --help`:\n{proof_verify_text}"
        );
    }
}

#[test]
fn top_level_help_hides_preview_commands_while_keeping_them_invocable() {
    let ord = OrdHarness::new("help-hidden-preview");

    let top_help = ord.run(["--help"]);
    assert_eq!(top_help.status.code(), Some(0));
    let top_text = String::from_utf8_lossy(&top_help.stdout);

    // Verify all four README category headings appear in `ord --help` and list
    // all 46 visible local-ready commands, omitting `hosted` and `rehearse`.
    let category_headings = [
        "Repository and everyday workflow:\n",
        "History editing and conflict resolution:\n",
        "Agent control, proofs, and verification:\n",
        "Inspection and Git colocation:\n",
    ];
    for heading in category_headings {
        assert!(
            top_text.contains(heading),
            "missing category heading {heading:?} in `ord --help`:\n{top_text}"
        );
    }

    let commands_section = top_text
        .split("Repository and everyday workflow:\n")
        .nth(1)
        .and_then(|rest| rest.split("\nOptions:\n").next())
        .unwrap_or_else(|| {
            panic!("missing categorized commands block in `ord --help`:\n{top_text}")
        });

    let listed_commands: Vec<&str> = commands_section
        .lines()
        .filter_map(|line| {
            let trimmed = line.strip_prefix("  ")?;
            let name = trimmed.split_whitespace().next()?;
            if name.starts_with('-') || name == "help" {
                return None;
            }
            Some(name)
        })
        .collect();

    assert_eq!(
        listed_commands.len(),
        46,
        "expected 46 visible commands in `ord --help` Commands: list, got {listed_commands:?}"
    );
    assert!(
        !listed_commands.contains(&"hosted"),
        "expected `hosted` to be hidden from default Commands: list:\n{commands_section}"
    );
    assert!(
        !listed_commands.contains(&"rehearse"),
        "expected `rehearse` to be hidden from default Commands: list:\n{commands_section}"
    );
    for expected in [
        "clone",
        "pull",
        "diff",
        "show",
        "range-diff",
        "branch",
        "switch",
        "stash",
        "describe",
        "squash",
        "split",
        "abandon",
        "shelve",
        "bisect",
        "redo",
        "apply",
        "gc",
        "doctor",
        "provenance",
        "pr",
        "workspace",
        "completions",
        "bugreport",
    ] {
        assert!(
            listed_commands.contains(&expected),
            "expected `{expected}` in `ord --help` Commands: list:\n{commands_section}"
        );
    }

    // Explicit hidden-command notice points opted-in users to the preview commands.
    assert!(
        top_text.contains("Experimental preview commands"),
        "expected experimental preview notice in `ord --help`:\n{top_text}"
    );
    assert!(
        top_text.contains("ord hosted --help") && top_text.contains("ord rehearse --help"),
        "expected opt-in help pointers in `ord --help`:\n{top_text}"
    );

    // Hidden preview commands remain fully invocable.
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0));

    let hosted_status = ord.run(["hosted", "status"]);
    assert_eq!(
        hosted_status.status.code(),
        Some(0),
        "ord hosted status failed: {}",
        String::from_utf8_lossy(&hosted_status.stderr)
    );

    let rehearse_help = ord.run(["rehearse", "--help"]);
    assert_eq!(rehearse_help.status.code(), Some(0));
    let rehearse_inventory = ord.run(["rehearse", "inventory"]);
    assert_eq!(
        rehearse_inventory.status.code(),
        Some(0),
        "ord rehearse inventory failed: {}",
        String::from_utf8_lossy(&rehearse_inventory.stderr)
    );
}
