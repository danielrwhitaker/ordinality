//! CLI integration tests for layered user/repository preferences, merge tool
//! defaults, command aliases, revset aliases, and `ord log` templates.

use std::fs;
use std::path::Path;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};

fn run_ok(ord: &OrdHarness, args: &[&str]) {
    let out = ord.run_in_process(args);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

fn assert_no_pref_temps(dir: &Path) {
    if !dir.is_dir() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with("preferences.tmp-"),
            "leftover temp preferences file: {name}"
        );
    }
}

#[test]
fn global_config_works_outside_repository_atomically_with_json_scopes() {
    let ord = OrdHarness::shared("prefs-global-outside");
    let outside = TestDir::new("prefs-outside-cwd");

    // `ord config set --global merge.tool meld` works outside any repository.
    let set = ord
        .command_in(
            outside.path(),
            ["config", "set", "--global", "merge.tool", "meld"],
        )
        .output()
        .unwrap();
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));
    assert_eq!(stdout(&set), "merge.tool = meld\n");

    let config_home = ord.dir().join("config-home");
    let prefs_file = config_home.join("preferences");
    assert!(prefs_file.is_file(), "global preferences file created");
    assert_no_pref_temps(&config_home);

    // `ord config path --global` returns the preferences file path.
    let path_out = ord
        .command_in(outside.path(), ["config", "path", "--global"])
        .output()
        .unwrap();
    assert_eq!(path_out.status.code(), Some(0), "{}", stderr(&path_out));
    assert_eq!(stdout(&path_out).trim(), prefs_file.display().to_string());

    // `ord config get --global merge.tool --json` reports key, value, mutable, scope.
    let get_json = ord
        .command_in(
            outside.path(),
            ["config", "get", "--global", "merge.tool", "--json"],
        )
        .output()
        .unwrap();
    assert_eq!(get_json.status.code(), Some(0), "{}", stderr(&get_json));
    assert_eq!(
        stdout(&get_json),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":true,\"data\":{\"key\":\"merge.tool\",\"value\":\"meld\",\"mutable\":true,\"scope\":\"global\"}}\n"
    );

    // `ord config list --global --json` lists entries with scope.
    let list_json = ord
        .command_in(outside.path(), ["config", "list", "--global", "--json"])
        .output()
        .unwrap();
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    assert!(
        stdout(&list_json).contains(
            "\"key\":\"merge.tool\",\"value\":\"meld\",\"mutable\":true,\"scope\":\"global\""
        ),
        "{}",
        stdout(&list_json)
    );

    // `ord config unset --global merge.tool` removes it cleanly.
    let unset = ord
        .command_in(
            outside.path(),
            ["config", "unset", "--global", "merge.tool"],
        )
        .output()
        .unwrap();
    assert_eq!(unset.status.code(), Some(0), "{}", stderr(&unset));
    assert_no_pref_temps(&config_home);

    let get_after = ord
        .command_in(outside.path(), ["config", "get", "--global", "merge.tool"])
        .output()
        .unwrap();
    assert_eq!(get_after.status.code(), Some(1));
}

#[test]
fn layered_precedence_and_validation_preserve_strict_repo_config() {
    let ord = OrdHarness::shared("prefs-layered");
    run_ok(&ord, &["init", "--no-git"]);

    // Set global and local preferences; local overrides global.
    run_ok(&ord, &["config", "set", "--global", "merge.tool", "meld"]);
    run_ok(
        &ord,
        &[
            "config",
            "set",
            "--global",
            "log.template",
            "{change_id_short}",
        ],
    );
    run_ok(&ord, &["config", "set", "--local", "merge.tool", "vimdiff"]);
    assert_no_pref_temps(&ord.work().join(".ord"));

    // Effective `merge.tool` comes from local scope; `log.template` from global scope.
    let get_tool = ord.run_in_process(["config", "get", "merge.tool", "--json"]);
    assert_eq!(get_tool.status.code(), Some(0), "{}", stderr(&get_tool));
    assert!(
        stdout(&get_tool).contains("\"value\":\"vimdiff\",\"mutable\":true,\"scope\":\"local\""),
        "{}",
        stdout(&get_tool)
    );

    let get_tpl = ord.run_in_process(["config", "get", "log.template", "--json"]);
    assert_eq!(get_tpl.status.code(), Some(0), "{}", stderr(&get_tpl));
    assert!(
        stdout(&get_tpl)
            .contains("\"value\":\"{change_id_short}\",\"mutable\":true,\"scope\":\"global\""),
        "{}",
        stdout(&get_tpl)
    );

    // Built-in default for `log.default_revset` reports `default` scope.
    let get_default = ord.run_in_process(["config", "get", "log.default_revset", "--json"]);
    assert_eq!(
        get_default.status.code(),
        Some(0),
        "{}",
        stderr(&get_default)
    );
    assert!(
        stdout(&get_default).contains("\"value\":\"@\",\"mutable\":true,\"scope\":\"default\""),
        "{}",
        stdout(&get_default)
    );

    // Invalid merge tool and malformed merge.tool_cmd are rejected on write.
    let bad_tool = ord.run_in_process(["config", "set", "--global", "merge.tool", "no-such-tool"]);
    assert_eq!(bad_tool.status.code(), Some(1));
    let bad_cmd = ord.run_in_process([
        "config",
        "set",
        "--global",
        "merge.tool_cmd",
        "\"unterminated",
    ]);
    assert_eq!(bad_cmd.status.code(), Some(1));

    // Repository storage keys cannot be targeted with --global.
    let bad_scope = ord.run_in_process(["config", "set", "--global", "max_new_file_size", "0"]);
    assert_eq!(bad_scope.status.code(), Some(1));

    // `.ord/config` remains strict and untouched by preferences writes.
    let disk_cfg = fs::read(ord.work().join(".ord/config")).unwrap();
    let parsed = pqvcs_cli::repo::Config::parse(&disk_cfg).unwrap();
    assert_eq!(parsed.format, 1);
}

#[test]
fn command_aliases_expand_chain_and_reject_shadowing_or_cycles() {
    let ord = OrdHarness::shared("prefs-cmd-aliases");
    run_ok(&ord, &["init", "--no-git"]);

    // Define `alias.st = status` and run `ord st`.
    run_ok(&ord, &["config", "set", "--global", "alias.st", "status"]);
    let st = ord.run_in_process(["st"]);
    let status = ord.run_in_process(["status"]);
    assert_eq!(st.status.code(), Some(0), "{}", stderr(&st));
    assert_eq!(st.stdout, status.stdout);

    // Chained alias with arguments forwarded.
    run_ok(
        &ord,
        &[
            "config",
            "set",
            "--global",
            "alias.ll",
            "log --no-graph -n 1",
        ],
    );
    run_ok(&ord, &["config", "set", "--local", "alias.l1", "ll"]);
    let l1 = ord.run_in_process(["l1"]);
    assert_eq!(l1.status.code(), Some(0), "{}", stderr(&l1));
    assert_eq!(stdout(&l1).lines().count(), 1, "{}", stdout(&l1));

    // Shadowing a built-in command is rejected.
    let shadow = ord.run_in_process(["config", "set", "--global", "alias.status", "log"]);
    assert_eq!(shadow.status.code(), Some(1));
    assert!(
        stderr(&shadow).contains("cannot shadow a built-in command"),
        "{}",
        stderr(&shadow)
    );

    // Recursive command alias cycle fails cleanly with exit 1.
    assert_eq!(
        ord.run_in_process(["config", "set", "--global", "alias.cyca", "cycb"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["config", "set", "--global", "alias.cycb", "cyca"])
            .status
            .code(),
        Some(0)
    );
    let cycle = ord.run_in_process(["cyca"]);
    assert_eq!(cycle.status.code(), Some(1));
    assert!(
        stderr(&cycle).contains("recursive alias cycle"),
        "{}",
        stderr(&cycle)
    );
}

mod command_aliases;

#[test]
fn revset_aliases_expand_respect_branch_priority_and_detect_cycles() {
    let ord = OrdHarness::shared("prefs-revset-aliases");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    fs::write(ord.work().join("a.txt"), b"one\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "first commit"])
            .status
            .code(),
        Some(0)
    );
    fs::write(ord.work().join("a.txt"), b"two\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "second commit"])
            .status
            .code(),
        Some(0)
    );

    // Define `revset-alias.prev = @-` and verify `ord log -r prev` matches `ord log -r @-`.
    assert_eq!(
        ord.run_in_process(["config", "set", "--global", "revset-alias.prev", "@-"])
            .status
            .code(),
        Some(0)
    );
    let via_alias = ord.run_in_process(["log", "--no-graph", "-r", "prev"]);
    let via_direct = ord.run_in_process(["log", "--no-graph", "-r", "@-"]);
    assert_eq!(via_alias.status.code(), Some(0), "{}", stderr(&via_alias));
    assert_eq!(via_alias.stdout, via_direct.stdout);
    assert!(stdout(&via_alias).contains("second commit"));

    // Recursive revset alias fails cleanly without stack overflow.
    assert_eq!(
        ord.run_in_process(["config", "set", "--local", "revset-alias.loopa", "loopb"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["config", "set", "--local", "revset-alias.loopb", "loopa"])
            .status
            .code(),
        Some(0)
    );
    let loop_out = ord.run_in_process(["log", "-r", "loopa"]);
    assert_eq!(loop_out.status.code(), Some(1));
    assert!(
        stderr(&loop_out).contains("recursive revset alias"),
        "{}",
        stderr(&loop_out)
    );
}

#[test]
fn log_default_revset_and_template_layering_and_escaping() {
    let ord = OrdHarness::shared("prefs-log-templates");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    fs::write(ord.work().join("f.txt"), b"v1\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "first\x1b[31mred"])
            .status
            .code(),
        Some(0)
    );
    fs::write(ord.work().join("f.txt"), b"v2\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "second"]).status.code(),
        Some(0)
    );

    // Set global template and local default revset.
    assert_eq!(
        ord.run_in_process([
            "config",
            "set",
            "--global",
            "log.template",
            "TPL:{change_id_short}|{description}"
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["config", "set", "--local", "log.default_revset", "@-"])
            .status
            .code(),
        Some(0)
    );

    // Default `ord log --no-graph` uses local `log.default_revset` (`@-`) and global `log.template`.
    let default_log = ord.run_in_process(["log", "--no-graph"]);
    assert_eq!(
        default_log.status.code(),
        Some(0),
        "{}",
        stderr(&default_log)
    );
    let text = stdout(&default_log);
    assert!(text.contains("TPL:"), "{text}");
    assert!(text.contains("second"), "{text}");
    // ANSI escape in description must be escaped by `crate::display::escape`.
    assert!(text.contains(r"first\x1b[31mred"), "{text}");
    assert!(!text.contains('\x1b'), "raw escape leaked: {text}");

    // `--template` and `--revision` override both configured defaults.
    let overridden = ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "@~2",
        "--template",
        "CLI:{description}",
    ]);
    assert_eq!(overridden.status.code(), Some(0), "{}", stderr(&overridden));
    let ov_text = stdout(&overridden);
    assert!(ov_text.contains(r"CLI:first\x1b[31mred"), "{ov_text}");
    assert!(!ov_text.contains("second"), "{ov_text}");
}

#[cfg(unix)]
#[test]
fn resolve_uses_configured_merge_tool_and_tool_flag_overrides() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared("prefs-resolve-tool");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    // Create a 3-way text conflict via `ord merge`.
    fs::write(ord.work().join("doc.txt"), b"base\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "base"]).status.code(),
        Some(0)
    );

    fs::write(ord.work().join("doc.txt"), b"left\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "left"]).status.code(),
        Some(0)
    );

    // Create a second branch from base via `ord duplicate` / `ord restore`? Even simpler:
    // use `ord undo`? Wait: let's check how `ord merge` works: create a second commit on base,
    // actually we can save left, then restore doc.txt to base? No, merge needs two divergent
    // revisions. Let's create a conflict using `ord merge` by saving base -> left, then
    // `ord duplicate -r @- -d @~2` or `ord agent`? Wait: `ord rebase` or `ord merge`:
    // Let's use `ord duplicate`? Actually `ord agent` is even simpler or `ord merge` with
    // `ord restore`? Let's check: base is `@~2`, left is `@-`. If we save a right commit
    // on top of base... let's use `ord agent` + `ord undo --run`!
    // Wait: `ord agent --name bot --hours 1 -- /bin/sh -c "printf 'agent\n' > doc.txt"`!
    let agent = ord.run([
        "agent",
        "--name",
        "bot",
        "--hours",
        "1",
        "--",
        "/bin/sh",
        "-c",
        "printf 'agent-edit\\n' > doc.txt",
    ]);
    assert_eq!(agent.status.code(), Some(0), "{}", stderr(&agent));
    fs::write(ord.work().join("doc.txt"), b"human-edit\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "human after agent"])
            .status
            .code(),
        Some(0)
    );

    // Find the agent run id from `ord agent list` and run `ord undo --run <id> --yes` to create a conflict.
    let runs = ord.run_in_process(["agent", "list"]);
    assert_eq!(runs.status.code(), Some(0), "{}", stderr(&runs));
    let run_id = stdout(&runs)
        .lines()
        .nth(1)
        .and_then(|line| line.split_whitespace().next())
        .expect("agent run id")
        .to_owned();
    let undo_run = ord.run_in_process(["undo", "--run", &run_id, "--yes"]);
    assert_eq!(undo_run.status.code(), Some(0), "{}", stderr(&undo_run));

    // Prepare two fake merge tool scripts.
    let tool_dir = TestDir::new_executable("prefs-mergetool-bin");
    let pref_script = tool_dir.path().join("pref-merge.sh");
    fs::write(
        &pref_script,
        "#!/bin/sh\nset -e\nprintf 'from-pref-tool\\n' > \"$4\"\n",
    )
    .unwrap();
    fs::set_permissions(&pref_script, fs::Permissions::from_mode(0o755)).unwrap();

    let env_script = tool_dir.path().join("env-merge.sh");
    fs::write(
        &env_script,
        "#!/bin/sh\nset -e\nprintf 'from-env-tool\\n' > \"$4\"\n",
    )
    .unwrap();
    fs::set_permissions(&env_script, fs::Permissions::from_mode(0o755)).unwrap();

    // Configure global `merge.tool_cmd` and run `ord resolve --all` without `--tool` or `ORD_MERGETOOL`.
    let pref_cmd = format!("{} $BASE $LOCAL $REMOTE $MERGED", pref_script.display());
    assert_eq!(
        ord.run_in_process(["config", "set", "--global", "merge.tool_cmd", &pref_cmd])
            .status
            .code(),
        Some(0)
    );
    let res = ord
        .command(["resolve", "--all"])
        .env_remove("ORD_MERGETOOL")
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(0), "{}", stderr(&res));
    assert_eq!(
        fs::read(ord.work().join("doc.txt")).unwrap(),
        b"from-pref-tool\n"
    );

    // Undo the resolution and verify `ORD_MERGETOOL` overrides `merge.tool_cmd`,
    // and `--tool` overrides preferences (failing fast on an unknown tool name).
    assert_eq!(ord.run_in_process(["undo"]).status.code(), Some(0));
    let bad_override = ord.run_in_process(["resolve", "--tool", "no-such-tool", "--all"]);
    assert_eq!(bad_override.status.code(), Some(1));

    let env_cmd = format!("{} $BASE $LOCAL $REMOTE $MERGED", env_script.display());
    let res_env = ord
        .command(["resolve", "--all"])
        .env("ORD_MERGETOOL", &env_cmd)
        .output()
        .unwrap();
    assert_eq!(res_env.status.code(), Some(0), "{}", stderr(&res_env));
    assert_eq!(
        fs::read(ord.work().join("doc.txt")).unwrap(),
        b"from-env-tool\n"
    );
}

#[test]
fn agent_guardrail_config_crud_validation_and_policy_command() {
    let ord = OrdHarness::shared("prefs-agent-config-policy");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    // Built-in defaults via `ord agent policy` (text & JSON) without mutating oplog.
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let default_policy = ord.run_in_process(["agent", "policy"]);
    assert_eq!(
        default_policy.status.code(),
        Some(0),
        "{}",
        stderr(&default_policy)
    );
    let default_text = stdout(&default_policy);
    assert!(
        default_text.contains("profile:") && default_text.contains("(none)"),
        "{default_text}"
    );
    assert!(
        default_text.contains("agent") && default_text.contains("(default)"),
        "{default_text}"
    );
    assert!(
        default_text.contains("8") && default_text.contains("**"),
        "{default_text}"
    );

    let default_json = ord.run_in_process(["agent", "policy", "--json"]);
    assert_eq!(
        default_json.status.code(),
        Some(0),
        "{}",
        stderr(&default_json)
    );
    let dj = stdout(&default_json);
    assert!(
        dj.contains("\"command\":\"agent policy\"")
            && dj.contains("\"profile\":null")
            && dj.contains("\"name\":\"agent\"")
            && dj.contains("\"name_source\":\"default\"")
            && dj.contains("\"hours\":8")
            && dj.contains("\"hours_source\":\"default\"")
            && dj.contains("\"scope\":[\"**\"]")
            && dj.contains("\"scope_source\":\"default\"")
            && dj.contains("\"deny_paths\":[]"),
        "{dj}"
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );

    // Configure global and local baseline agent guardrails + named profiles.
    for cmd in [
        vec![
            "config",
            "set",
            "--global",
            "agent.default_name",
            "global-bot",
        ],
        vec!["config", "set", "--global", "agent.default_hours", "4"],
        vec![
            "config",
            "set",
            "--global",
            "agent.default_scope",
            "crates/**,docs/**",
        ],
        vec![
            "config",
            "set",
            "--global",
            "agent.deny_paths",
            ".env*,secrets/**",
        ],
        vec![
            "config",
            "set",
            "--global",
            "agent.profile.docs.name",
            "docs-bot",
        ],
        vec!["config", "set", "--global", "agent.profile.docs.hours", "2"],
        vec![
            "config",
            "set",
            "--global",
            "agent.profile.docs.scope",
            "docs/**",
        ],
        vec![
            "config",
            "set",
            "--global",
            "agent.profile.docs.deny_paths",
            "docs/internal/**",
        ],
        vec!["config", "set", "--local", "agent.default_name", "repo-bot"],
        vec!["config", "set", "--local", "agent.deny_paths", "Cargo.lock"],
        vec![
            "config",
            "set",
            "--local",
            "agent.profile.coder.name",
            "coder-bot",
        ],
        vec!["config", "set", "--local", "agent.profile.coder.hours", "3"],
        vec![
            "config",
            "set",
            "--local",
            "agent.profile.coder.scope",
            "crates/**",
        ],
        vec![
            "config",
            "set",
            "--local",
            "agent.profile.coder.deny_paths",
            "crates/secret/**",
        ],
    ] {
        let out = ord.run_in_process(cmd.clone());
        assert_eq!(out.status.code(), Some(0), "cmd={cmd:?}: {}", stderr(&out));
    }

    // `ord config get` and `ord config list` surface effective merged agent guardrails.
    let get_deny = ord.run_in_process(["config", "get", "agent.deny_paths", "--json"]);
    assert_eq!(get_deny.status.code(), Some(0), "{}", stderr(&get_deny));
    assert!(
        stdout(&get_deny).contains(
            "\"value\":\".env*,secrets/**,Cargo.lock\",\"mutable\":true,\"scope\":\"merged\""
        ),
        "{}",
        stdout(&get_deny)
    );

    let list_json = ord.run_in_process(["config", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    let lj = stdout(&list_json);
    assert!(
        lj.contains("\"key\":\"agent.default_name\",\"value\":\"repo-bot\",\"mutable\":true,\"scope\":\"local\"")
            && lj.contains("\"key\":\"agent.default_hours\",\"value\":\"4\",\"mutable\":true,\"scope\":\"global\"")
            && lj.contains("\"key\":\"agent.deny_paths\",\"value\":\".env*,secrets/**,Cargo.lock\",\"mutable\":true,\"scope\":\"merged\"")
            && lj.contains("\"key\":\"agent.profile.docs.scope\",\"value\":\"docs/**\",\"mutable\":true,\"scope\":\"global\""),
        "{lj}"
    );

    // `ord agent policy --profile docs --json` merges baseline + profile deny_paths with source layers.
    let docs_policy = ord.run_in_process(["agent", "policy", "--profile", "docs", "--json"]);
    assert_eq!(
        docs_policy.status.code(),
        Some(0),
        "{}",
        stderr(&docs_policy)
    );
    let dp = stdout(&docs_policy);
    assert!(
        dp.contains("\"profile\":\"docs\"")
            && dp.contains("\"name\":\"docs-bot\"")
            && dp.contains("\"name_source\":\"profile:docs (global)\"")
            && dp.contains("\"hours\":2")
            && dp.contains("\"hours_source\":\"profile:docs (global)\"")
            && dp.contains("\"scope\":[\"docs/**\"]")
            && dp.contains("\"scope_source\":\"profile:docs (global)\"")
            && dp.contains(
                "\"deny_paths\":[\".env*\",\"secrets/**\",\"Cargo.lock\",\"docs/internal/**\"]"
            )
            && dp.contains("{\"pattern\":\".env*\",\"source\":\"global\"}")
            && dp.contains("{\"pattern\":\"Cargo.lock\",\"source\":\"local\"}")
            && dp.contains(
                "{\"pattern\":\"docs/internal/**\",\"source\":\"profile:docs (global)\"}"
            )
            && dp.contains("\"profiles\":[\"coder\",\"docs\"]"),
        "{dp}"
    );

    // Unknown profile fails closed with JSON error envelope when --json is set.
    let unknown_policy =
        ord.run_in_process(["agent", "policy", "--profile", "nonexistent", "--json"]);
    assert_eq!(unknown_policy.status.code(), Some(1));
    assert!(
        stderr(&unknown_policy).contains("\"kind\":\"unknown_agent_profile\""),
        "{}",
        stderr(&unknown_policy)
    );

    // Invalid values are rejected by `ord config set`.
    for bad_cmd in [
        vec!["config", "set", "--local", "agent.default_hours", "0"],
        vec!["config", "set", "--local", "agent.default_hours", "169"],
        vec!["config", "set", "--local", "agent.default_hours", "two"],
        vec![
            "config",
            "set",
            "--local",
            "agent.default_scope",
            "../escape",
        ],
        vec![
            "config",
            "set",
            "--local",
            "agent.deny_paths",
            "/etc/passwd",
        ],
        vec![
            "config",
            "set",
            "--local",
            "agent.deny_paths",
            "!Cargo.lock",
        ],
        vec![
            "config",
            "set",
            "--local",
            "agent.profile.bad!name.hours",
            "2",
        ],
        vec![
            "config",
            "set",
            "--local",
            "agent.profile.docs.unknown",
            "1",
        ],
    ] {
        let out = ord.run_in_process(bad_cmd.clone());
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected failure for {bad_cmd:?}"
        );
    }

    // `ord config unset` removes a key cleanly.
    let unset = ord.run_in_process(["config", "unset", "--local", "agent.default_name", "--json"]);
    assert_eq!(unset.status.code(), Some(0), "{}", stderr(&unset));
    let after_unset = ord.run_in_process(["config", "get", "agent.default_name", "--json"]);
    assert!(
        stdout(&after_unset)
            .contains("\"value\":\"global-bot\",\"mutable\":true,\"scope\":\"global\""),
        "{}",
        stdout(&after_unset)
    );

    // `.ord/config` remains strict and untouched.
    let disk_cfg = fs::read(ord.work().join(".ord/config")).unwrap();
    let parsed = pqvcs_cli::repo::Config::parse(&disk_cfg).unwrap();
    assert_eq!(parsed.format, 1);
}

#[test]
fn agent_runs_apply_layered_defaults_profiles_and_no_default_deny() {
    let ord = OrdHarness::shared("prefs-agent-runs");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    let bin = pqvcs_cli_test_support::binary();
    let bin_str = bin.to_string_lossy().into_owned();

    // Configure global baseline + local baseline + named profile.
    assert_eq!(
        ord.run_in_process([
            "config",
            "set",
            "--global",
            "agent.default_name",
            "daily-bot"
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["config", "set", "--global", "agent.default_hours", "3"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process([
            "config",
            "set",
            "--global",
            "agent.default_scope",
            "crates/**"
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["config", "set", "--global", "agent.deny_paths", ".env*"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["config", "set", "--local", "agent.deny_paths", "secrets/**"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process([
            "config",
            "set",
            "--local",
            "agent.profile.docs.name",
            "docs-bot"
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["config", "set", "--local", "agent.profile.docs.hours", "2"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process([
            "config",
            "set",
            "--local",
            "agent.profile.docs.scope",
            "docs/**"
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process([
            "config",
            "set",
            "--local",
            "agent.profile.docs.deny_paths",
            "docs/private/**",
        ])
        .status
        .code(),
        Some(0)
    );

    // 1. Bare `ord agent -- <cmd>` applies configured defaults into DelegationRecord.
    let run1 = ord.run(["agent", "--", &bin_str, "version"]);
    assert_eq!(run1.status.code(), Some(0), "{}", stderr(&run1));

    let list1 = ord.run_in_process(["agent", "list"]);
    let id1 = stdout(&list1)
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().next())
        .expect("run1 id")
        .to_owned();
    let show1 = ord.run_in_process(["agent", "show", &id1, "--json"]);
    assert_eq!(show1.status.code(), Some(0), "{}", stderr(&show1));
    let s1 = stdout(&show1);
    assert!(
        s1.contains("\"workload\":\"local:daily-bot\"")
            && s1.contains("\"scope\":[\"crates/**\"]")
            && s1.contains("\"deny_paths\":[\".env*\",\"secrets/**\"]"),
        "{s1}"
    );

    // 2. `ord agent --profile docs -- <cmd>` applies profile and merges deny_paths additively.
    let run2 = ord.run(["agent", "--profile", "docs", "--", &bin_str, "version"]);
    assert_eq!(run2.status.code(), Some(0), "{}", stderr(&run2));

    let list2 = ord.run_in_process(["agent", "list"]);
    let id2 = stdout(&list2)
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().next())
        .expect("run2 id")
        .to_owned();
    let show2 = ord.run_in_process(["agent", "show", &id2, "--json"]);
    assert_eq!(show2.status.code(), Some(0), "{}", stderr(&show2));
    let s2 = stdout(&show2);
    assert!(
        s2.contains("\"workload\":\"local:docs-bot\"")
            && s2.contains("\"scope\":[\"docs/**\"]")
            && s2.contains("\"deny_paths\":[\".env*\",\"secrets/**\",\"docs/private/**\"]"),
        "{s2}"
    );

    // 3. Temporary `--scope` narrowing keeps inherited deny_paths active.
    let run3 = ord.run([
        "agent",
        "--scope",
        "crates/pqvcs-cli/**",
        "--deny-path",
        "tmp/**",
        "--",
        &bin_str,
        "version",
    ]);
    assert_eq!(run3.status.code(), Some(0), "{}", stderr(&run3));

    let list3 = ord.run_in_process(["agent", "list"]);
    let id3 = stdout(&list3)
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().next())
        .expect("run3 id")
        .to_owned();
    let show3 = ord.run_in_process(["agent", "show", &id3, "--json"]);
    let s3 = stdout(&show3);
    assert!(
        s3.contains("\"scope\":[\"crates/pqvcs-cli/**\"]")
            && s3.contains("\"deny_paths\":[\".env*\",\"secrets/**\",\"tmp/**\"]"),
        "{s3}"
    );

    // 4. `--no-default-deny` clears inherited deny_paths for one run while keeping explicit `--deny-path`.
    let run4 = ord.run([
        "agent",
        "--profile",
        "docs",
        "--no-default-deny",
        "--deny-path",
        "only-this/**",
        "--",
        &bin_str,
        "version",
    ]);
    assert_eq!(run4.status.code(), Some(0), "{}", stderr(&run4));

    let list4 = ord.run_in_process(["agent", "list"]);
    let id4 = stdout(&list4)
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().next())
        .expect("run4 id")
        .to_owned();
    let show4 = ord.run_in_process(["agent", "show", &id4, "--json"]);
    let s4 = stdout(&show4);
    assert!(
        s4.contains("\"scope\":[\"docs/**\"]") && s4.contains("\"deny_paths\":[\"only-this/**\"]"),
        "{s4}"
    );

    // 5. Unknown `--profile` fails closed before spawning child or writing to oplog.
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let bad_prof = ord.run([
        "agent",
        "--profile",
        "does-not-exist",
        "--",
        &bin_str,
        "version",
    ]);
    assert_eq!(bad_prof.status.code(), Some(1));
    assert!(
        stderr(&bad_prof).contains("unknown agent profile 'does-not-exist'"),
        "{}",
        stderr(&bad_prof)
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
}

#[cfg(unix)]
#[test]
fn agent_configured_deny_paths_enforce_scope_violation_at_runtime() {
    let ord = OrdHarness::shared("prefs-agent-enforce");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    assert_eq!(
        ord.run_in_process([
            "config",
            "set",
            "--local",
            "agent.deny_paths",
            ".env*,secrets/**"
        ])
        .status
        .code(),
        Some(0)
    );

    // Attempting to write `.env.local` under bare `ord agent -- <cmd>` fails closed with scope violation.
    let denied = ord.run([
        "agent",
        "--",
        "/bin/sh",
        "-c",
        "printf 'TOP_SECRET=1\\n' > .env.local",
    ]);
    assert_eq!(denied.status.code(), Some(1));
    assert!(
        stderr(&denied).contains("out of delegation scope")
            && stderr(&denied).contains(".env.local"),
        "{}",
        stderr(&denied)
    );
}

#[test]
fn core_editor_config_round_trips_global_and_local_without_mutating_storage_config() {
    let ord = OrdHarness::shared("prefs-core-editor");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );
    let storage_config_before = fs::read(ord.work().join(".ord/config")).unwrap();

    // Global set/get/list.
    let set_global =
        ord.run_in_process(["config", "set", "--global", "core.editor", "code --wait"]);
    assert_eq!(set_global.status.code(), Some(0), "{}", stderr(&set_global));
    assert_eq!(stdout(&set_global), "core.editor = code --wait\n");

    let get_global = ord.run_in_process(["config", "get", "--global", "core.editor"]);
    assert_eq!(get_global.status.code(), Some(0), "{}", stderr(&get_global));
    assert_eq!(stdout(&get_global), "code --wait\n");

    let list_global = ord.run_in_process(["config", "list", "--global"]);
    assert_eq!(
        list_global.status.code(),
        Some(0),
        "{}",
        stderr(&list_global)
    );
    assert!(
        stdout(&list_global).contains("core.editor = code --wait\n"),
        "{}",
        stdout(&list_global)
    );

    // Local overrides global in default (auto) scope.
    let set_local = ord.run_in_process(["config", "set", "--local", "core.editor", "hx --grammar"]);
    assert_eq!(set_local.status.code(), Some(0), "{}", stderr(&set_local));

    let get_auto = ord.run_in_process(["config", "get", "core.editor"]);
    assert_eq!(get_auto.status.code(), Some(0), "{}", stderr(&get_auto));
    assert_eq!(stdout(&get_auto), "hx --grammar\n");

    let list_local = ord.run_in_process(["config", "list", "--local"]);
    assert_eq!(list_local.status.code(), Some(0), "{}", stderr(&list_local));
    assert!(
        stdout(&list_local).contains("core.editor = hx --grammar\n"),
        "{}",
        stdout(&list_local)
    );

    // Invalid syntax (unterminated quote or whitespace-only) is rejected.
    let bad_quote = ord.run_in_process([
        "config",
        "set",
        "--global",
        "core.editor",
        "vim 'unterminated",
    ]);
    assert_ne!(bad_quote.status.code(), Some(0));
    let bad_blank = ord.run_in_process(["config", "set", "--local", "core.editor", "   "]);
    assert_ne!(bad_blank.status.code(), Some(0));

    // Unsetting local falls back to global; unsetting global clears it.
    let unset_local = ord.run_in_process(["config", "unset", "--local", "core.editor"]);
    assert_eq!(
        unset_local.status.code(),
        Some(0),
        "{}",
        stderr(&unset_local)
    );
    let get_after_local_unset = ord.run_in_process(["config", "get", "core.editor"]);
    assert_eq!(stdout(&get_after_local_unset), "code --wait\n");

    let unset_global = ord.run_in_process(["config", "unset", "--global", "core.editor"]);
    assert_eq!(
        unset_global.status.code(),
        Some(0),
        "{}",
        stderr(&unset_global)
    );
    let get_after_global_unset = ord.run_in_process(["config", "get", "core.editor"]);
    assert_ne!(get_after_global_unset.status.code(), Some(0));

    // `.ord/config` storage invariants are completely untouched.
    assert_eq!(
        fs::read(ord.work().join(".ord/config")).unwrap(),
        storage_config_before
    );
}

#[cfg(unix)]
#[test]
fn agent_scope_violation_deduplicates_child_report_and_keeps_unrelated_exit_report() {
    let ord = OrdHarness::new("prefs-agent-dedup-scope");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));
    let bin = pqvcs_cli_test_support::binary();
    let script = format!(
        "printf 'secret' > secret.txt && '{}' save -m oops",
        bin.display()
    );

    // Child `ord save` reports the scope violation; `ord agent` must not print it twice.
    let child_reported = ord.run(["agent", "--scope", "src/**", "--", "/bin/sh", "-c", &script]);
    assert_eq!(child_reported.status.code(), Some(1));
    let err = stderr(&child_reported);
    assert_eq!(err.matches("out of delegation scope").count(), 1, "{err}");
    let list = ord.run(["agent", "list", "--json"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    assert!(
        stdout(&list).contains("\"status\":\"ended\""),
        "{}",
        stdout(&list)
    );

    // Clean up on the fresh repo with `ord restore secret.txt`.
    assert_eq!(ord.run(["restore", "secret.txt"]).status.code(), Some(0));

    // Unrelated non-zero child exit leaving an out-of-scope file must still report on end_run.
    let unrelated = ord.run([
        "agent",
        "--scope",
        "src/**",
        "--",
        "/bin/sh",
        "-c",
        "printf 'secret' > secret.txt && exit 2",
    ]);
    assert_eq!(unrelated.status.code(), Some(1));
    let uerr = stderr(&unrelated);
    assert_eq!(uerr.matches("out of delegation scope").count(), 1, "{uerr}");
}

#[test]
fn subcommand_help_groups_global_flags_under_global_options_heading() {
    let ord = OrdHarness::new("prefs-help-global-heading");
    let out = ord.run(["status", "--help"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let help = stdout(&out);
    let heading_pos = help
        .find("Global Options:")
        .expect("missing Global Options heading");
    let before = &help[..heading_pos];
    let after = &help[heading_pos..];
    assert!(
        before.contains("--no-snapshot"),
        "subcommand option missing before heading:\n{help}"
    );
    for flag in [
        "-C <PATH>",
        "--repository",
        "--color",
        "--no-pager",
        "--time",
        "--json",
        "--quiet",
    ] {
        assert!(
            after.contains(flag),
            "expected {flag} under Global Options:\n{help}"
        );
        assert!(
            !before.contains(flag),
            "global flag {flag} leaked above Global Options:\n{help}"
        );
    }
}
