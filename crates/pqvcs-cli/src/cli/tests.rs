use std::ffi::OsString;

use clap::{Command as ClapCommand, CommandFactory, FromArgMatches};

use super::dispatch::{
    build_scoped_command, parse_cli_from, scan_stage_one, NestedChild, TopCommand,
};
use super::{
    expand_cli_aliases_from, help_topic_text, match_fast_path, parse_lock_timeout,
    scan_leading_for_alias, Cli, FastPath, FastPathCommand,
};

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn fast_path(
    command: FastPathCommand,
    json: bool,
    change_dir: &[&str],
    repository: Option<&str>,
) -> FastPath {
    FastPath {
        command,
        json,
        change_dir: change_dir.iter().map(std::path::PathBuf::from).collect(),
        repository: repository.map(std::path::PathBuf::from),
    }
}

#[test]
fn fast_path_matches_exact_commands() {
    assert_eq!(
        match_fast_path(&os_args(&["version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V"])),
        Some(fast_path(FastPathCommand::Version, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["version", "--json"])),
        Some(fast_path(FastPathCommand::Version, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "version"])),
        Some(fast_path(FastPathCommand::Version, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "version"])),
        Some(fast_path(FastPathCommand::Version, false, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C.", "version", "--json"])),
        Some(fast_path(FastPathCommand::Version, true, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", "a", "-C", "b", "version"])),
        Some(fast_path(
            FastPathCommand::Version,
            false,
            &["a", "b"],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R", ".", "version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--repository", ".", "version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--repository=.", "version", "--json"])),
        Some(fast_path(FastPathCommand::Version, true, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            false,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--json"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            false,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--json", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--no-snapshot", "--json"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "status", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            false,
            &["."],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&[
            "-C",
            "a",
            "-Cb",
            "status",
            "--json",
            "--no-snapshot"
        ])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &["a", "b"],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R", ".", "status", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            false,
            &[],
            Some(".")
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R.", "--json", "status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            true,
            &[],
            Some(".")
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "list"])),
        Some(fast_path(FastPathCommand::ConfigList, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "list", "--json"])),
        Some(fast_path(FastPathCommand::ConfigList, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "--json", "list"])),
        Some(fast_path(FastPathCommand::ConfigList, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "config", "list"])),
        Some(fast_path(FastPathCommand::ConfigList, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "config", "list"])),
        Some(fast_path(FastPathCommand::ConfigList, false, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R", ".", "config", "list", "--json"])),
        Some(fast_path(FastPathCommand::ConfigList, true, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "path"])),
        Some(fast_path(FastPathCommand::ConfigPath, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "path", "--json"])),
        Some(fast_path(FastPathCommand::ConfigPath, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "--json", "path"])),
        Some(fast_path(FastPathCommand::ConfigPath, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "config", "path"])),
        Some(fast_path(FastPathCommand::ConfigPath, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "config", "path"])),
        Some(fast_path(FastPathCommand::ConfigPath, false, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--repository=.", "config", "path", "--json"])),
        Some(fast_path(FastPathCommand::ConfigPath, true, &[], Some(".")))
    );
}

#[test]
fn fast_path_falls_through_for_flags_help_and_extra_args() {
    for args in [
        &[][..],
        &["-h"],
        &["--help"],
        &["version", "--help"],
        &["version", "-h"],
        &["version", "--json", "--json"],
        &["--json", "version", "--json"],
        &["-C", ".", "--version"],
        &["-C", ".", "-V"],
        &["-R", ".", "--version"],
        &["--version", "--extra"],
        &["-V", "--extra"],
        &["-C"],
        &["-R"],
        &["--repository"],
        &["--repository=", "status"],
        &["-C", "", "status"],
        &["-C", "-h", "status"],
        &["-R", "-h", "status"],
        &["-C", ".", "-R", ".", "status"],
        &["-R", ".", "-C", ".", "status"],
        &["-C", ".", "--repository=.", "status"],
        &["-R", "a", "-R", "b", "status"],
        &["--repository", "a", "--repository=b", "status"],
        &["status", "--help"],
        &["status", "--no-snapshot", "--no-snapshot"],
        &["status", "--json", "--json"],
        &["status", "-C", "."],
        &["-q", "version"],
        &["--quiet", "version"],
        &["-v", "version"],
        &["--verbose", "version"],
        &["-q", "status"],
        &["-q", "status", "--json"],
        &["-v", "status"],
        &["--color", "never", "status"],
        &["--no-pager", "status"],
        &["--", "status"],
        &["config"],
        &["config", "--help"],
        &["config", "list", "--help"],
        &["config", "list", "--global"],
        &["config", "list", "--json", "--extra"],
        &["config", "--json", "list", "--json"],
        &["config", "list", "path"],
        &["config", "path", "--help"],
        &["config", "path", "--local"],
        &["config", "get", "format"],
        &["save", "-m", "hi"],
    ] {
        assert_eq!(match_fast_path(&os_args(args)), None, "args={args:?}");
    }
}

#[cfg(unix)]
#[test]
fn fast_path_rejects_non_utf8_trailing_arg() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"\xff").to_os_string();
    assert_eq!(
        match_fast_path(&[OsString::from("version"), bad.clone()]),
        None
    );
    assert_eq!(
        match_fast_path(&[
            OsString::from("config"),
            OsString::from("list"),
            bad.clone()
        ]),
        None
    );
    assert_eq!(
        match_fast_path(&[OsString::from("-C"), bad.clone(), OsString::from("status")]),
        None
    );
    assert_eq!(
        match_fast_path(&[OsString::from("-R"), bad, OsString::from("status")]),
        None
    );
}

#[test]
fn help_topics_cover_all_revset_functions_and_template_placeholders() {
    let revsets = help_topic_text(&os_args(&["help", "revsets"])).unwrap();
    for func in crate::revset::REVSET_FUNCTIONS {
        assert!(
            revsets.contains(&format!("{func}(")),
            "ord help revsets missing {func}(...)"
        );
    }
    for op in ["A..B", "..B", "A..", "A & B", "A ~ B", "A | B"] {
        assert!(revsets.contains(op), "ord help revsets missing {op}");
    }

    let templates = help_topic_text(&os_args(&["help", "templates"])).unwrap();
    for name in crate::prefs::ALL_LOG_PLACEHOLDER_NAMES {
        assert!(
            templates.contains(&format!("{{{name}}}")),
            "ord help templates missing {{{name}}}"
        );
    }

    assert_eq!(help_topic_text(&os_args(&["help"])), None);
    assert_eq!(help_topic_text(&os_args(&["help", "log"])), None);
    assert_eq!(help_topic_text(&os_args(&["help", "unknown"])), None);
}

fn count_subcommands(cmd: &ClapCommand) -> usize {
    cmd.get_subcommands()
        .map(|sub| 1 + count_subcommands(sub))
        .sum()
}

fn assert_parse_matches_full_cli(cmd: &mut ClapCommand, args: &[&str]) {
    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push(OsString::from("ord"));
    full_args.extend(args.iter().map(OsString::from));

    let expected = cmd
        .try_get_matches_from_mut(&full_args)
        .and_then(|matches| Cli::from_arg_matches(&matches).map_err(|err| err.format(cmd)));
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
fn two_stage_registry_covers_every_top_and_nested_subcommand() {
    let full = Cli::command();
    let total = count_subcommands(&full);
    assert!(
        total >= 70,
        "expected full Cli tree to have >= 70 subcommands, got {total}"
    );

    for top_sub in full.get_subcommands() {
        let top_name = top_sub.get_name();
        if top_name == "help" {
            continue;
        }
        let top = TopCommand::from_name(top_name)
            .unwrap_or_else(|| panic!("TopCommand missing top-level subcommand {top_name:?}"));
        assert_eq!(top.cli_name(), top_name);

        for alias in top_sub.get_visible_aliases() {
            let alias_top = TopCommand::from_name(alias).unwrap_or_else(|| {
                panic!("TopCommand missing visible alias {alias:?} for {top_name:?}")
            });
            assert_eq!(alias_top, top);
            let stage_one = scan_stage_one(&os_args(&["ord", alias])).unwrap_or_else(|| {
                panic!("scan_stage_one returned None for visible alias {alias:?}")
            });
            assert_eq!(stage_one.top(), top);
            assert_eq!(stage_one.child(), None);
        }

        if top_sub.has_subcommands() {
            assert!(
                top.has_subcommands(),
                "TopCommand::{top:?} ({top_name}) has clap subcommands but has_subcommands() is false"
            );
            for child_sub in top_sub.get_subcommands() {
                let child_name = child_sub.get_name();
                if child_name == "help" {
                    continue;
                }
                let nested = NestedChild::from_group_and_name(top, child_name)
                    .unwrap_or_else(|| panic!("NestedChild missing {top_name} {child_name}"));
                let stage_one = scan_stage_one(&os_args(&["ord", top_name, child_name]))
                    .unwrap_or_else(|| {
                        panic!("scan_stage_one returned None for {top_name} {child_name}")
                    });
                assert_eq!(stage_one.top(), top);
                assert_eq!(stage_one.child(), Some(nested));
                for alias in top_sub.get_visible_aliases() {
                    let alias_stage = scan_stage_one(&os_args(&["ord", alias, child_name]))
                        .unwrap_or_else(|| {
                            panic!("scan_stage_one returned None for {alias} {child_name}")
                        });
                    assert_eq!(alias_stage.top(), top);
                    assert_eq!(alias_stage.child(), Some(nested));
                }
            }
        }
    }
}

#[test]
fn differential_all_top_and_nested_help_and_errors() {
    let mut full = Cli::command();
    full.build();

    let subcommands: Vec<(String, Vec<String>, bool, Vec<String>)> = full
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help")
        .map(|sub| {
            let aliases = sub.get_visible_aliases().map(str::to_owned).collect();
            let children = sub
                .get_subcommands()
                .filter(|child| child.get_name() != "help")
                .map(|child| child.get_name().to_owned())
                .collect();
            (
                sub.get_name().to_owned(),
                aliases,
                sub.has_subcommands(),
                children,
            )
        })
        .collect();

    for (top_name, aliases, has_subcommands, children) in &subcommands {
        for invocation_name in std::iter::once(top_name).chain(aliases.iter()) {
            assert_parse_matches_full_cli(&mut full, &[invocation_name, "--help"]);
            assert_parse_matches_full_cli(&mut full, &[invocation_name, "-h"]);
            assert_parse_matches_full_cli(&mut full, &[invocation_name, "--no-such-flag-xyz"]);
            assert_parse_matches_full_cli(&mut full, &[invocation_name, "-V"]);
            assert_parse_matches_full_cli(&mut full, &["-C", ".", invocation_name, "--help"]);

            if *has_subcommands {
                assert_parse_matches_full_cli(&mut full, &[invocation_name]);
                assert_parse_matches_full_cli(&mut full, &[invocation_name, "help"]);
                assert_parse_matches_full_cli(&mut full, &[invocation_name, "no-such-child"]);
                for child_name in children {
                    assert_parse_matches_full_cli(
                        &mut full,
                        &[invocation_name, child_name, "--help"],
                    );
                    assert_parse_matches_full_cli(&mut full, &[invocation_name, child_name, "-h"]);
                    assert_parse_matches_full_cli(
                        &mut full,
                        &[invocation_name, child_name, "--no-such-flag-xyz"],
                    );
                    assert_parse_matches_full_cli(&mut full, &[invocation_name, child_name, "-V"]);
                    assert_parse_matches_full_cli(
                        &mut full,
                        &[invocation_name, "help", child_name],
                    );
                }
            }
        }
    }
}

#[test]
fn differential_global_flags_conflicts_fallbacks_and_valid_commands() {
    let mut full = Cli::command();
    full.build();

    for args in [
        // Fallbacks and top-level help/version
        &[][..],
        &["-h"],
        &["--help"],
        &["-V"],
        &["--version"],
        &["help"],
        &["help", "status"],
        &["help", "config", "get"],
        &["no-such-command"],
        &["--", "status"],
        &["-C"],
        &["-R"],
        &["--repository"],
        &["--color"],
        &["--time"],
        &["-C", "-h", "status"],
        &["-C", "--help", "status"],
        &["-C", ".", "--version"],
        &["-C", "-R", "status"],
        &["-R", "a", "-R", "b", "status"],
        &["--no-pager", "--no-pager", "status"],
        &["--color", "auto", "--color", "never", "status"],
        &["--color", "invalid", "status"],
        &["--time", "invalid", "status"],
        &["--no-pager=true", "status"],
        &["--unknown-global", "status"],
        // Global flags before, after, and between subcommands
        &["-C", ".", "version"],
        &["-C.", "version", "--json"],
        &["-C", "a", "-C", "b", "status", "--json"],
        &["status", "-C", ".", "--json"],
        &["-R", ".", "status"],
        &["-R.", "status"],
        &["--repository", ".", "status"],
        &["--repository=.", "status"],
        &["--color", "never", "--no-pager", "--time", "iso", "status"],
        &["--color=always", "--time=relative", "status", "--no-pager"],
        &["--lock-timeout", "500ms", "status"],
        &["--lock-timeout=10s", "status"],
        &["status", "--lock-timeout", "2m"],
        &["--lock-timeout", "250", "config", "get", "lock_timeout_ms"],
        &["--lock-timeout"],
        &["--lock-timeout", "bad", "status"],
        &["-q", "version"],
        &["--quiet", "version"],
        &["-v", "version"],
        &["--verbose", "version"],
        &["version", "-q"],
        &["version", "-v"],
        &["-q", "-v", "version"],
        &["--quiet", "--verbose", "status"],
        &["-q", "status", "--verbose"],
        &["completions", "bash"],
        &["completions", "zsh"],
        &["completions", "fish"],
        &["completions", "powershell"],
        &["doctor"],
        &["doctor", "--json"],
        &["-v", "doctor", "--json"],
        &["config", "-C", ".", "get", "format"],
        &["-C", ".", "config", "get", "format", "--json"],
        &["config", "get", "format", "-C", "."],
        &["config", "set", "ui.color", "never"],
        &["config", "set", "core.editor", "--no-pager"],
        &["config", "unset", "ui.color"],
        &["config", "list", "--global", "--json"],
        &["config", "path", "--local"],
        // -C / -R conflicts in all positions
        &["-C", ".", "-R", ".", "status"],
        &["status", "-C", ".", "-R", "."],
        &["-C", ".", "status", "--repository", "."],
        &["config", "-C", ".", "get", "-R", ".", "format"],
        &["-C", ".", "config", "get", "format", "--repository=."],
        // Nested groups (including unit variants and kebab-case children)
        &["op", "log", "-n", "5", "--json"],
        &["op", "show", "@", "--stat"],
        &["op", "diff", "--from", "@-"],
        &["proof", "show", "bundle.ocp", "--json"],
        &["proof", "verify", "bundle.ocp", "--json"],
        &["hosted", "status", "--json"],
        &["hosted", "disable-sync"],
        &["hosted", "enable-sync"],
        &["git", "colocate"],
        &["git", "sync"],
        &["git", "sync", "--allow-unavailable"],
        &["git", "fetch", "--all"],
        &["git", "mapping", "--json"],
        &["verify", "--trusted-only", "--local-trust-only"],
        &["file", "list", "--json"],
        &["file", "show", "README.md"],
        &["file", "annotate", "README.md"],
        &["file", "search", "pattern"],
        &["blame", "README.md"],
        &["branch"],
        &["branch", "--json"],
        &["branch", "list", "--json"],
        &["branch", "create", "feat"],
        &["branch", "create", "feat", "-r", "@-"],
        &["branch", "set", "feat"],
        &["branch", "delete", "feat", "--force"],
        &["bookmark"],
        &["bookmark", "--json"],
        &["bookmark", "list", "--json"],
        &["bookmark", "create", "feat"],
        &["bookmark", "set", "feat", "-f"],
        &["bookmark", "delete", "feat", "--force"],
        &["switch", "feat"],
        &["switch", "-c", "feat", "--dry-run", "--json"],
        &["switch", "--detach", "@-"],
        &["checkout", "feat"],
        &["checkout", "-c", "feat", "--dry-run", "--json"],
        &["checkout", "--detach", "@-"],
        &["stash"],
        &["stash", "--json"],
        &["stash", "push", "-m", "wip"],
        &["stash", "list", "--json"],
        &["stash", "pop", "--dry-run"],
        &["stash", "drop", "0"],
        &["tag", "list", "--json"],
        &["tag", "set", "v1"],
        &["tag", "delete", "v1"],
        &["key", "list", "--json"],
        &["key", "export"],
        &["rehearse", "inventory", "--json"],
        &["rehearse", "pairs", "--json"],
        // Agent (optional subcommand + trailing command after --)
        &["agent", "--name", "bot", "--hours", "2", "--", "true"],
        &["agent", "--allow-expired-exit", "--", "true"],
        &["agent", "--", "echo", "-h", "--no-pager"],
        &["agent", "--", "list"],
        &["agent", "-C", ".", "--", "list"],
        &["agent", "--name", "bot", "list"],
        &["agent", "list", "--name", "bot"],
        &["agent", "-C", ".", "list", "--json"],
        &["agent", "list", "--json"],
        &["agent", "show", "abcd", "--stat"],
        &["agent", "diff", "abcd"],
        &["agent", "policy", "--json"],
        &["agent", "close", "--all", "--json"],
        // Usage errors from cli_usage.rs
        &["status", "--no-such-flag"],
        &["undo", "--op", "a", "--run", "b"],
        &["undo", "--yes"],
        &["agent", "--hours", "x", "--", "true"],
        &["agent", "--name", "a"],
        &["log", "--ops", "-r", "main"],
        &["log", "--ops", "a.txt"],
        &["who", "-r", "main"],
        &["who", "-n", "1"],
        &["config", "get"],
    ] {
        assert_parse_matches_full_cli(&mut full, args);
    }
}

#[test]
fn non_fast_path_commands_build_scoped_tree_not_full_tree() {
    let full_count = count_subcommands(&Cli::command());
    assert!(full_count >= 70, "full_count={full_count}");

    for (args, expected_subcommands) in [
        (&["ord", "-C", ".", "version"][..], 1usize),
        (&["ord", "status", "--json"], 1),
        (&["ord", "-C", ".", "status"], 1),
        (&["ord", "config", "get", "format"], 2),
        (&["ord", "-C", ".", "config", "get", "format"], 2),
        (&["ord", "hosted", "disable-sync"], 2),
        (&["ord", "git", "sync"], 2),
        (&["ord", "op", "log", "-n", "5"], 2),
        (&["ord", "-q", "version"], 1),
        (&["ord", "--verbose", "doctor", "--json"], 1),
        (&["ord", "completions", "bash"], 1),
        (&["ord", "checkout", "main"], 1),
        (&["ord", "checkout", "--help"], 1),
        (&["ord", "branch", "list"], 2),
        (&["ord", "bookmark", "list"], 2),
        (&["ord", "bookmark", "create", "feat"], 2),
        (&["ord", "stash", "pop"], 2),
        (&["ord", "stash", "list"], 2),
        (&["ord", "agent", "list"], 2),
        (&["ord", "-C", ".", "agent", "policy"], 2),
        (&["ord", "agent", "close", "--all"], 2),
    ] {
        let os = os_args(args);
        let stage_one =
            scan_stage_one(&os).unwrap_or_else(|| panic!("expected stage_one match for {args:?}"));
        let scoped = build_scoped_command(stage_one);
        let scoped_count = count_subcommands(&scoped);
        assert_eq!(
            scoped_count, expected_subcommands,
            "expected scoped tree of {expected_subcommands} subcommands for {args:?}, got {scoped_count} (full={full_count})"
        );
    }

    // Hybrid groups fall back to eager group args (child == None) when bare,
    // when a help flag appears before `--`, or when agent run flags / `--` precede.
    for args in [
        &["ord", "branch"][..],
        &["ord", "bookmark"],
        &["ord", "bookmark", "--help"],
        &["ord", "branch", "list", "--help"],
        &["ord", "stash"],
        &["ord", "stash", "--json"],
        &["ord", "agent", "--", "true"],
        &["ord", "agent", "--", "list"],
        &["ord", "agent", "--name", "bot", "--", "true"],
        &["ord", "agent", "--name", "bot", "list"],
        &["ord", "agent", "-C", ".", "policy"],
        &["ord", "agent", "list", "--help"],
    ] {
        let stage_one = scan_stage_one(&os_args(args))
            .unwrap_or_else(|| panic!("expected stage_one match for {args:?}"));
        assert_eq!(
            stage_one.child(),
            None,
            "expected eager hybrid group fallback (child=None) for {args:?}"
        );
    }
}

#[test]
fn run_in_process_captures_plain_json_and_error_output() {
    let dir = std::env::temp_dir().join(format!("ord-cli-inproc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Plain fast-path command.
    let plain = super::run_in_process(&dir, ["version"]);
    assert_eq!(plain.exit_code, 0);
    assert_eq!(
        String::from_utf8_lossy(&plain.stdout),
        format!("{}\n", crate::commands::version::VERSION_BANNER)
    );
    assert!(plain.stderr.is_empty());

    // JSON fast-path command.
    let json_out = super::run_in_process(&dir, ["version", "--json"]);
    assert_eq!(json_out.exit_code, 0);
    let json_text = String::from_utf8_lossy(&json_out.stdout);
    assert!(json_text.contains("\"command\":\"version\""));
    assert!(json_text.contains("\"ok\":true"));
    assert!(json_out.stderr.is_empty());

    // Error in JSON mode goes to stderr with JSON error envelope and exit code 1.
    let err_json = super::run_in_process(&dir, ["status", "--json"]);
    assert_eq!(err_json.exit_code, 1);
    assert!(err_json.stdout.is_empty());
    let err_text = String::from_utf8_lossy(&err_json.stderr);
    assert!(err_text.contains("\"command\":\"status\""));
    assert!(err_text.contains("\"ok\":false"));

    // Usage error returns exit code 2 on stderr.
    let usage = super::run_in_process(&dir, ["--not-a-real-flag"]);
    assert_eq!(usage.exit_code, 2);
    assert!(usage.stdout.is_empty());
    assert!(!usage.stderr.is_empty());

    // Fast-path with -C / -R and --no-snapshot against an initialized repo.
    let repo_dir = dir.join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let init = super::run_in_process(&repo_dir, ["init"]);
    assert_eq!(
        init.exit_code,
        0,
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let repo_str = repo_dir.to_str().unwrap();

    let status_c =
        super::run_in_process(&dir, ["-C", repo_str, "status", "--no-snapshot", "--json"]);
    assert_eq!(
        status_c.exit_code,
        0,
        "status failed: {}",
        String::from_utf8_lossy(&status_c.stderr)
    );
    assert!(String::from_utf8_lossy(&status_c.stdout).contains("\"command\":\"status\""));
    assert!(status_c.stderr.is_empty());

    let cfg_path_r = super::run_in_process(&dir, ["-R", repo_str, "config", "path", "--json"]);
    assert_eq!(cfg_path_r.exit_code, 0);
    assert!(String::from_utf8_lossy(&cfg_path_r.stdout).contains("\"command\":\"config path\""));
    assert!(cfg_path_r.stderr.is_empty());

    let ver_c = super::run_in_process(&dir, ["-C", repo_str, "version", "--json"]);
    assert_eq!(ver_c.exit_code, 0);
    assert!(String::from_utf8_lossy(&ver_c.stdout).contains("\"command\":\"version\""));
    assert!(ver_c.stderr.is_empty());

    // Invalid -C on JSON fast path still emits JSON error envelope on stderr.
    let missing_dir = dir.join("does-not-exist");
    let missing_str = missing_dir.to_str().unwrap();
    let bad_c_status = super::run_in_process(&dir, ["-C", missing_str, "status", "--json"]);
    assert_eq!(bad_c_status.exit_code, 1);
    assert!(bad_c_status.stdout.is_empty());
    let bad_c_stderr = String::from_utf8_lossy(&bad_c_status.stderr);
    assert!(bad_c_stderr.contains("\"command\":\"status\""));
    assert!(bad_c_stderr.contains("\"ok\":false"));

    let bad_c_ver = super::run_in_process(&dir, ["-C", missing_str, "version", "--json"]);
    assert_eq!(bad_c_ver.exit_code, 1);
    assert!(bad_c_ver.stdout.is_empty());
    let bad_c_ver_stderr = String::from_utf8_lossy(&bad_c_ver.stderr);
    assert!(bad_c_ver_stderr.contains("\"command\":\"version\""));
    assert!(bad_c_ver_stderr.contains("\"ok\":false"));

    // Conflicting -C and -R falls through to clap usage error (exit code 2).
    let conflict = super::run_in_process(&dir, ["-C", repo_str, "-R", repo_str, "status"]);
    assert_eq!(conflict.exit_code, 2);
    assert!(conflict.stdout.is_empty());
    assert!(!conflict.stderr.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parse_lock_timeout_supports_ms_s_m_and_plain_milliseconds() {
    use std::time::Duration;

    assert_eq!(parse_lock_timeout("0").unwrap(), Duration::from_millis(0));
    assert_eq!(
        parse_lock_timeout("250").unwrap(),
        Duration::from_millis(250)
    );
    assert_eq!(
        parse_lock_timeout("500ms").unwrap(),
        Duration::from_millis(500)
    );
    assert_eq!(parse_lock_timeout("10s").unwrap(), Duration::from_secs(10));
    assert_eq!(parse_lock_timeout("2m").unwrap(), Duration::from_secs(120));

    for bad in [
        "",
        "-5",
        "5msx",
        "ms",
        "s",
        "m",
        "1.5s",
        "abc",
        "999999999999999999999m",
    ] {
        assert!(
            parse_lock_timeout(bad).is_err(),
            "expected error for {bad:?}"
        );
    }
}

#[test]
fn expand_cli_aliases_skips_lock_timeout_flag() {
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;
    use std::fs;

    let tmp = pqvcs_cli_core::test_tmp::temp_root().join(format!(
        "pqvcs-cli-alias-lock-timeout-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let repo = crate::repo::Repo::init(&tmp, HashAlgorithm::Sha384, Profile::Default).unwrap();
    fs::write(
        crate::prefs::local_preferences_path(repo.dir()),
        "alias.st = status --json\n",
    )
    .unwrap();
    drop(repo);

    let tmp_str = tmp.to_str().unwrap();
    let expanded = expand_cli_aliases_from(
        None,
        os_args(&["ord", "-C", tmp_str, "--lock-timeout", "500ms", "st"]),
    )
    .unwrap();
    assert_eq!(
        expanded,
        os_args(&[
            "ord",
            "-C",
            tmp_str,
            "--lock-timeout",
            "500ms",
            "status",
            "--json"
        ])
    );

    let expanded_eq = expand_cli_aliases_from(
        None,
        os_args(&["ord", "--lock-timeout=2s", "-C", tmp_str, "st"]),
    )
    .unwrap();
    assert_eq!(
        expanded_eq,
        os_args(&[
            "ord",
            "--lock-timeout=2s",
            "-C",
            tmp_str,
            "status",
            "--json"
        ])
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn typo_hints_suggest_similar_subcommands_and_flags() {
    let subcmd_err = parse_cli_from(&os_args(&["ord", "stauts"])).unwrap_err();
    assert_eq!(subcmd_err.exit_code(), 2);
    let subcmd_rendered = subcmd_err.render().to_string();
    assert!(
        subcmd_rendered.contains("status"),
        "expected typo suggestion for `status`, got:\n{subcmd_rendered}"
    );

    let flag_err = parse_cli_from(&os_args(&["ord", "status", "--jsno"])).unwrap_err();
    assert_eq!(flag_err.exit_code(), 2);
    let flag_rendered = flag_err.render().to_string();
    assert!(
        flag_rendered.contains("--json"),
        "expected typo suggestion for `--json`, got:\n{flag_rendered}"
    );
}

#[test]
fn unified_short_flags_output_aliases_quiet_and_provenance_json_parse() {
    let mut full_cmd = Cli::command();
    full_cmd.build();
    let hex16 = "11".repeat(16);
    let hex48 = "22".repeat(48);

    // -f / --force on all 9 updated commands (+ tag set)
    for args in [
        &["rebase", "-f", "-d", "@"][..],
        &["merge", "-f", "@", "@-"],
        &["duplicate", "-f", "@"],
        &["resolve", "-f", "--all"],
        &["restore", "-f", "a.txt"],
        &["apply", "-f", "patch.diff"],
        &["undo", "-f"],
        &["redo", "-f"],
        &["git", "push", "-f"],
        &["tag", "set", "-f", "v1"],
        // -y / --yes
        &["undo", "--run", "abcd", "-y"],
        &["hosted", "unenroll", "-y"],
        // -n / --dry-run
        &["gc", "-n"],
        &["hosted", "policy-import", "-n", "release.bin"],
        // -o / --output and legacy --out
        &["proof", "create", "-o", "out.ocp"],
        &["proof", "create", "--output", "out.ocp"],
        &["proof", "warrant", "--run", "abcd", "-o", "out.acw"],
        &["proof", "warrant", "--run", "abcd", "--output", "out.acw"],
        &[
            "proof",
            "protect",
            "in.ocp",
            "--descriptor",
            "d.bin",
            "--reconciliation",
            "r.bin",
            "--evaluation-time",
            "150",
            "-o",
            "out.ocp",
        ],
        &[
            "proof",
            "protect",
            "in.ocp",
            "--descriptor",
            "d.bin",
            "--reconciliation",
            "r.bin",
            "--evaluation-time",
            "150",
            "--output",
            "out.ocp",
        ],
        // provenance --json and legacy --format json
        &["provenance", "@", "--json"],
        &["provenance", "@", "--format", "json"],
        // global -q / --quiet before and after subcommands
        &["-q", "status"],
        &["--quiet", "status"],
        &["status", "-q"],
        &["-q", "hosted", "status"],
        &["hosted", "-q", "status"],
    ] {
        assert_parse_matches_full_cli(&mut full_cmd, args);
        let mut full = vec![OsString::from("ord")];
        full.extend(args.iter().map(OsString::from));
        assert!(
            parse_cli_from(&full).is_ok(),
            "expected Ok parse for {args:?}"
        );
    }

    // hosted preview accepts -o, --output, and legacy --out
    for flag in ["-o", "--output", "--out"] {
        let args = [
            "hosted",
            "preview",
            "--team",
            &hex16,
            "--authority-journal",
            &hex16,
            "--target-log",
            &hex16,
            "--target",
            "refs/heads/main",
            "--trusted-policy-publisher",
            &hex48,
            "--witness-roster-digest",
            &hex48,
            "--grant",
            "enrolled-reader",
            "--transfer",
            "policy-distribution",
            "--evidence",
            "enrollment-metadata",
            "--retention-ms",
            "1000",
            "--cancellation-export-ms",
            "500",
            flag,
            "preview.bin",
        ];
        assert_parse_matches_full_cli(&mut full_cmd, &args);
        let mut full = vec![OsString::from("ord")];
        full.extend(args.iter().map(OsString::from));
        assert!(
            parse_cli_from(&full).is_ok(),
            "expected Ok parse for hosted preview {flag}"
        );
    }

    // provenance --json conflicts with --format
    for conflict in [
        &["provenance", "@", "--json", "--format", "text"][..],
        &["provenance", "@", "--json", "--format", "json"],
    ] {
        assert_parse_matches_full_cli(&mut full_cmd, conflict);
        let mut full = vec![OsString::from("ord")];
        full.extend(conflict.iter().map(OsString::from));
        let err = parse_cli_from(&full).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }
}

#[test]
fn builtin_commands_matches_clap_subcommands_without_duplicates() {
    use std::collections::BTreeSet;

    let mut cmd = Cli::command();
    cmd.build();

    let mut clap_commands: BTreeSet<&str> = BTreeSet::new();
    for sub in cmd.get_subcommands() {
        clap_commands.insert(sub.get_name());
        for alias in sub.get_all_aliases() {
            clap_commands.insert(alias);
        }
    }

    let builtin_commands: BTreeSet<&str> = crate::prefs::BUILTIN_COMMANDS.iter().copied().collect();
    assert_eq!(
        builtin_commands.len(),
        crate::prefs::BUILTIN_COMMANDS.len(),
        "prefs::BUILTIN_COMMANDS contains duplicate entries"
    );
    assert_eq!(
        builtin_commands, clap_commands,
        "prefs::BUILTIN_COMMANDS drifted from clap top-level subcommands"
    );
}

#[test]
fn alias_prescanner_skips_every_clap_global_flag() {
    let mut cmd = Cli::command();
    cmd.build();

    let mut global_count = 0usize;
    for arg in cmd.get_arguments().filter(|a| a.is_global_set()) {
        global_count += 1;
        let takes_values = arg.get_action().takes_values();
        let sample_val = arg
            .get_possible_values()
            .into_iter()
            .next()
            .map(|v| v.get_name().to_owned())
            .unwrap_or_else(|| "sample".to_owned());

        if let Some(long) = arg.get_long() {
            let flag = format!("--{long}");
            if takes_values {
                let sep = os_args(&["ord", &flag, &sample_val, "my-alias"]);
                let scan = scan_leading_for_alias(&sep).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {flag} <val>")
                });
                assert_eq!(
                    scan.candidate_idx, 3,
                    "unexpected candidate index for {flag} <val>"
                );

                let attached = format!("{flag}={sample_val}");
                let eq = os_args(&["ord", &attached, "my-alias"]);
                let scan = scan_leading_for_alias(&eq).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {attached}")
                });
                assert_eq!(
                    scan.candidate_idx, 2,
                    "unexpected candidate index for {attached}"
                );

                let missing = os_args(&["ord", &flag]);
                assert_eq!(
                    scan_leading_for_alias(&missing),
                    None,
                    "missing value for {flag} must short-circuit so clap reports usage error"
                );
            } else {
                let args = os_args(&["ord", &flag, "my-alias"]);
                let scan = scan_leading_for_alias(&args).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {flag}")
                });
                assert_eq!(
                    scan.candidate_idx, 2,
                    "unexpected candidate index for {flag}"
                );
            }
        }

        if let Some(short) = arg.get_short() {
            let flag = format!("-{short}");
            if takes_values {
                let sep = os_args(&["ord", &flag, &sample_val, "my-alias"]);
                let scan = scan_leading_for_alias(&sep).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {flag} <val>")
                });
                assert_eq!(
                    scan.candidate_idx, 3,
                    "unexpected candidate index for {flag} <val>"
                );

                let attached = format!("-{short}{sample_val}");
                let att = os_args(&["ord", &attached, "my-alias"]);
                let scan = scan_leading_for_alias(&att).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {attached}")
                });
                assert_eq!(
                    scan.candidate_idx, 2,
                    "unexpected candidate index for {attached}"
                );

                let missing = os_args(&["ord", &flag]);
                assert_eq!(
                    scan_leading_for_alias(&missing),
                    None,
                    "missing value for {flag} must short-circuit so clap reports usage error"
                );
            } else {
                let args = os_args(&["ord", &flag, "my-alias"]);
                let scan = scan_leading_for_alias(&args).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {flag}")
                });
                assert_eq!(
                    scan.candidate_idx, 2,
                    "unexpected candidate index for {flag}"
                );
            }
        }
    }

    assert!(
        global_count >= 6,
        "expected at least 6 global flags on Cli, found {global_count}"
    );
}

#[test]
fn alias_prescanner_handles_mixed_globals_and_short_circuits() {
    let mixed = os_args(&[
        "ord",
        "--no-pager",
        "-q",
        "-C",
        "dir-a",
        "--color=never",
        "--time",
        "utc",
        "-Cdir-b",
        "st",
        "--json",
    ]);
    let scan = scan_leading_for_alias(&mixed).expect("mixed globals should reach candidate");
    assert_eq!(scan.candidate_idx, 9);
    assert_eq!(
        scan.change_dir,
        vec![
            std::path::PathBuf::from("dir-a"),
            std::path::PathBuf::from("dir-b")
        ]
    );
    assert_eq!(scan.repository, None);

    let with_repo = os_args(&[
        "ord",
        "--quiet",
        "--color",
        "never",
        "--repository=repo-path",
        "--time=utc",
        "--no-pager",
        "st",
    ]);
    let scan = scan_leading_for_alias(&with_repo).expect("repo + globals should reach candidate");
    assert_eq!(scan.candidate_idx, 7);
    assert!(scan.change_dir.is_empty());
    assert_eq!(scan.repository, Some(std::path::PathBuf::from("repo-path")));

    for short_circuit in [
        &["ord"][..],
        &["ord", "--", "st"],
        &["ord", "-h", "st"],
        &["ord", "--help", "st"],
        &["ord", "-V", "st"],
        &["ord", "--version", "st"],
        &["ord", "--unknown-flag", "st"],
        &["ord", "--no-pager", "--unknown-flag", "st"],
        &["ord", "--color"],
        &["ord", "--time"],
        &["ord", "-C"],
        &["ord", "-R"],
        &["ord", "--repository"],
    ] {
        assert_eq!(
            scan_leading_for_alias(&os_args(short_circuit)),
            None,
            "expected short-circuit for {short_circuit:?}"
        );
    }
}
