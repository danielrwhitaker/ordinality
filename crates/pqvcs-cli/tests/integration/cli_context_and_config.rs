//! Integration tests for global `-C` / `-R`/`--repository` flags,
//! `ord init [<directory>]`, and `ord config`.

use std::fs;
use std::path::Path;

use pqvcs_cli::repo::{Config, DEFAULT_MAX_NEW_FILE_SIZE};

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};

fn run_in(ord: &OrdHarness, cwd: &Path, args: &[&str]) -> std::process::Output {
    let mut cmd = ord.command(args);
    cmd.current_dir(cwd);
    cmd.output().unwrap()
}

fn assert_no_config_temps(repo_root: &Path) {
    let temps: Vec<_> = fs::read_dir(repo_root.join(".ord"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("config.tmp-"))
        .collect();
    assert!(temps.is_empty(), "stray config temp files: {temps:?}");
}

#[test]
fn c_and_r_cannot_be_combined_and_exit_2() {
    let ord = OrdHarness::shared("ctx-conflict");
    let out = ord.run_in_process(["-C", ".", "-R", ".", "status"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));

    let out = ord.run_in_process(["-C", ".", "--repository", ".", "status"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
}

#[test]
fn chained_c_flags_resolve_relative_to_previous_directory() {
    let ord = OrdHarness::shared("ctx-chain-c");
    let target = ord.work().join("a").join("b");
    fs::create_dir_all(&target).unwrap();

    let init = run_in(&ord, &target, &["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let out = ord.run_in_process(["-C", "a", "-C", "b", "status"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("working copy"), "{}", stdout(&out));
}

#[test]
fn nonexistent_or_file_c_and_r_do_not_walk_up_to_ancestor_repo() {
    let ord = OrdHarness::shared("ctx-no-walk");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let file = ord.work().join("not-a-dir.txt");
    fs::write(&file, b"hello").unwrap();

    for args in [
        ["-C", "missing-subdir", "status"],
        ["-C", "not-a-dir.txt", "status"],
        ["-R", "missing-subdir", "status"],
        ["-R", "not-a-dir.txt", "status"],
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected failure for {args:?}, got stdout={}",
            stdout(&out)
        );
    }
}

#[test]
fn init_with_directory_creates_parents_and_rejects_non_directory() {
    let ord = OrdHarness::shared("init-path");
    let nested = ord.work().join("nested").join("new-repo");

    let out = ord.run_in_process(["init", "--no-git", "nested/new-repo"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let init_out = stdout(&out);
    assert!(
        init_out.starts_with("initialized ord repository at "),
        "{init_out}"
    );
    assert!(
        init_out.contains("git colocation: off (skipped with --no-git)\n"),
        "{init_out}"
    );
    assert!(init_out.contains("tracked files: 0\n"), "{init_out}");
    assert!(
        init_out.contains("next: ord status, ord save -m \"<message>\", ord agent -- <cmd>, ord proof create, ord verify\n"),
        "{init_out}"
    );
    assert!(nested.join(".ord").is_dir());
    assert!(nested.join(".ord/config").is_file());
    assert!(
        !ord.work().join(".ord").exists(),
        "caller directory must not be initialized"
    );

    let verify = ord.run_in_process(["-R", "nested/new-repo", "verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));

    // -C parent init child initializes parent/child.
    let parent = ord.work().join("parent");
    fs::create_dir_all(&parent).unwrap();
    let out = ord.run_in_process(["-C", "parent", "init", "--no-git", "child"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(parent.join("child").join(".ord").is_dir());

    // Reject a regular file target.
    let file = ord.work().join("blocking-file");
    fs::write(&file, b"not a directory").unwrap();
    let fail = ord.run_in_process(["init", "--no-git", "blocking-file"]);
    assert_eq!(fail.status.code(), Some(1));
    assert!(!stderr(&fail).is_empty());
}

#[test]
fn all_repo_aware_commands_work_via_c_and_r_from_external_directory() {
    let ord = OrdHarness::shared("ctx-all-cmds");
    let caller = TestDir::new("ctx-caller");
    let repo_dir = ord.work().join("target-repo");
    let sub_dir = repo_dir.join("sub");
    let repo_str = repo_dir.to_str().unwrap();
    let sub_str = sub_dir.to_str().unwrap();

    // Initialize repo via positional directory from caller dir.
    let init = run_in(&ord, caller.path(), &["init", "--no-git", repo_str]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    fs::create_dir_all(&sub_dir).unwrap();
    fs::write(sub_dir.join("note.txt"), b"v1\n").unwrap();

    for (flag_name, flag) in [("C", "-C"), ("R", "-R")] {
        // 1. status
        let out = run_in(&ord, caller.path(), &[flag, repo_str, "status"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} status: {}",
            stderr(&out)
        );

        // 2. save
        fs::write(sub_dir.join("note.txt"), format!("v-{flag_name}\n")).unwrap();
        let out = run_in(
            &ord,
            caller.path(),
            &[
                flag,
                repo_str,
                "save",
                "-m",
                &format!("save via {flag_name}"),
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} save: {}",
            stderr(&out)
        );

        // 3. log (including repo-relative path from subdir)
        let out = run_in(&ord, caller.path(), &[flag, sub_str, "log", "note.txt"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} log: {}",
            stderr(&out)
        );
        assert!(
            stdout(&out).contains(&format!("save via {flag_name}")),
            "{flag_name} log: {}",
            stdout(&out)
        );

        // 4. who (including repo-relative path from subdir)
        let out = run_in(&ord, caller.path(), &[flag, sub_str, "who", "note.txt"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} who: {}",
            stderr(&out)
        );
        assert!(
            stdout(&out).contains("you "),
            "{flag_name} who: {}",
            stdout(&out)
        );

        // 5. verify --json
        let out = run_in(&ord, caller.path(), &[flag, repo_str, "verify", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} verify: {}",
            stderr(&out)
        );
        assert!(stdout(&out).contains("\"ok\":true"), "{}", stdout(&out));

        // 6. restore
        fs::write(sub_dir.join("note.txt"), b"dirty\n").unwrap();
        let out = run_in(&ord, caller.path(), &[flag, sub_str, "restore", "note.txt"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} restore: {}",
            stderr(&out)
        );
        assert_eq!(
            fs::read_to_string(sub_dir.join("note.txt")).unwrap(),
            format!("v-{flag_name}\n")
        );

        // 7. resolve --list
        let out = run_in(&ord, caller.path(), &[flag, repo_str, "resolve", "--list"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} resolve: {}",
            stderr(&out)
        );
        assert_eq!(stdout(&out), "no conflicts\n");

        // 8. undo
        fs::write(sub_dir.join("temp.txt"), b"undo me\n").unwrap();
        let snap = run_in(&ord, caller.path(), &[flag, repo_str, "status"]);
        assert_eq!(snap.status.code(), Some(0), "{}", stderr(&snap));
        let out = run_in(&ord, caller.path(), &[flag, repo_str, "undo"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} undo: {}",
            stderr(&out)
        );
        assert!(!sub_dir.join("temp.txt").exists());

        // 9. git mapping --json
        let out = run_in(
            &ord,
            caller.path(),
            &[flag, repo_str, "git", "mapping", "--json"],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} git: {}",
            stderr(&out)
        );

        // 10. hosted preview --json
        let hex16 = "01".repeat(16);
        let hex48 = "02".repeat(48);
        let out = run_in(
            &ord,
            caller.path(),
            &[
                flag,
                repo_str,
                "hosted",
                "preview",
                "--json",
                "--team",
                &hex16,
                "--authority-journal",
                &hex16,
                "--target-log",
                &hex16,
                "--target",
                "main",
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
                "1000",
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} hosted: {}",
            stderr(&out)
        );

        // 11. agent + 12. undo --run
        let agent_script = if cfg!(windows) {
            vec!["cmd", "/C", "exit", "0"]
        } else {
            vec!["true"]
        };
        let mut agent_args = vec![flag, repo_str, "agent", "--name", "bot", "--"];
        agent_args.extend(agent_script);
        let out = run_in(&ord, caller.path(), &agent_args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} agent: {}",
            stderr(&out)
        );

        let ops_out = run_in(&ord, caller.path(), &[flag, repo_str, "log", "--ops"]);
        assert_eq!(ops_out.status.code(), Some(0), "{}", stderr(&ops_out));
        let run_prefix = stdout(&ops_out)
            .lines()
            .find_map(|line| {
                let (_, rest) = line.split_once("agent ")?;
                rest.split_whitespace().next().map(str::to_owned)
            })
            .expect("agent run in log --ops");
        let undo_run = run_in(
            &ord,
            caller.path(),
            &[flag, repo_str, "undo", "--run", &run_prefix, "--yes"],
        );
        assert_eq!(
            undo_run.status.code(),
            Some(0),
            "{flag_name} undo --run: {}",
            stderr(&undo_run)
        );

        // 13. proof create (also checks external output path semantics for -R vs -C)
        fs::write(
            sub_dir.join(format!("proof-{flag_name}.txt")),
            format!("proof {flag_name}\n"),
        )
        .unwrap();
        let bundle_name = format!("bundle-{flag_name}.ocp");
        let out = run_in(
            &ord,
            caller.path(),
            &[
                flag,
                repo_str,
                "proof",
                "create",
                "--output",
                &bundle_name,
                "--json",
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} proof create: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        if flag == "-R" {
            assert!(
                caller.path().join(&bundle_name).is_file(),
                "-R must resolve --output relative to caller cwd"
            );
            assert!(!repo_dir.join(&bundle_name).exists());
        } else {
            assert!(
                repo_dir.join(&bundle_name).is_file(),
                "-C must resolve --output relative to -C directory"
            );
            assert!(!caller.path().join(&bundle_name).exists());
        }

        // 14. config list
        let out = run_in(&ord, caller.path(), &[flag, repo_str, "config", "list"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} config: {}",
            stderr(&out)
        );
        assert!(stdout(&out).contains("max_new_file_size = 1048576"));
    }
}

#[test]
fn relative_pqvcs_key_dir_resolves_against_caller_cwd_under_c_and_r() {
    let ord = OrdHarness::new("ctx-rel-keydir");
    let caller = TestDir::new("ctx-key-caller");
    let rel_keys = caller.path().join("my-keys");
    fs::create_dir_all(&rel_keys).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&rel_keys, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let repo_dir = ord.work().join("external-repo");
    let repo_str = repo_dir.to_str().unwrap();

    // Initialize repo using relative PQVCS_KEY_DIR from caller cwd.
    let mut init_cmd = ord.command(["init", "--no-git", repo_str]);
    init_cmd
        .current_dir(caller.path())
        .env("PQVCS_KEY_DIR", "my-keys");
    let init = init_cmd.output().unwrap();
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Running -C and -R with relative PQVCS_KEY_DIR must still find caller/my-keys,
    // not repo_dir/my-keys.
    for flag in ["-C", "-R"] {
        let mut cmd = ord.command([flag, repo_str, "status"]);
        cmd.current_dir(caller.path())
            .env("PQVCS_KEY_DIR", "my-keys");
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{flag}: {}", stderr(&out));
        assert!(
            !repo_dir.join("my-keys").exists(),
            "{flag} must not create key store inside target repo"
        );
    }
}

#[test]
fn config_list_get_set_unset_path_and_json_contract() {
    let ord = OrdHarness::shared("config-crud");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // list text matches Config::parse round-trip.
    let list = ord.run_in_process(["config", "list"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    let parsed = Config::parse(&list.stdout).unwrap();
    assert_eq!(parsed.format, 1);
    assert_eq!(parsed.max_new_file_size, DEFAULT_MAX_NEW_FILE_SIZE);

    // get all 7 keys.
    for key in [
        "format",
        "repository",
        "hash",
        "profile",
        "case_insensitive",
        "normalization",
        "max_new_file_size",
        "git_provenance_trailers",
    ] {
        let out = ord.run_in_process(["config", "get", key]);
        assert_eq!(out.status.code(), Some(0), "get {key}: {}", stderr(&out));
        assert!(!stdout(&out).trim().is_empty(), "empty value for {key}");
    }
    let size = ord.run_in_process(["config", "get", "max_new_file_size"]);
    assert_eq!(stdout(&size), "1048576\n");

    // path prints .ord/config.
    let path_out = ord.run_in_process(["config", "path"]);
    assert_eq!(path_out.status.code(), Some(0), "{}", stderr(&path_out));
    assert!(
        stdout(&path_out).trim().ends_with(".ord/config")
            || stdout(&path_out).trim().ends_with(".ord\\config"),
        "{}",
        stdout(&path_out)
    );

    // set max_new_file_size 0 and verify on disk + round-trip.
    let set = ord.run_in_process(["config", "set", "max_new_file_size", "0"]);
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));
    assert_eq!(stdout(&set), "max_new_file_size = 0\n");
    assert_no_config_temps(&ord.work());
    let disk = fs::read(ord.work().join(".ord/config")).unwrap();
    let parsed_after_set = Config::parse(&disk).unwrap();
    assert_eq!(parsed_after_set.max_new_file_size, 0);

    // unset max_new_file_size restores DEFAULT_MAX_NEW_FILE_SIZE.
    let unset = ord.run_in_process(["config", "unset", "max_new_file_size"]);
    assert_eq!(unset.status.code(), Some(0), "{}", stderr(&unset));
    assert_eq!(stdout(&unset), "max_new_file_size = 1048576\n");
    assert_no_config_temps(&ord.work());
    let disk = fs::read(ord.work().join(".ord/config")).unwrap();
    let parsed_after_unset = Config::parse(&disk).unwrap();
    assert_eq!(
        parsed_after_unset.max_new_file_size,
        DEFAULT_MAX_NEW_FILE_SIZE
    );

    // JSON envelopes for list and get.
    let list_json = ord.run_in_process(["config", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    let list_text = stdout(&list_json);
    assert!(
        list_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config list\",\"ok\":true,\"data\":{"
        ),
        "{list_text}"
    );
    for field in [
        "\"format\":1",
        "\"repository\":\"",
        "\"hash\":\"sha384\"",
        "\"profile\":\"default\"",
        "\"case_insensitive\":",
        "\"normalization\":\"",
        "\"max_new_file_size\":1048576",
        "\"git_provenance_trailers\":false",
    ] {
        assert!(list_text.contains(field), "missing {field}: {list_text}");
    }
    assert!(list_text.ends_with("}}\n"), "{list_text}");

    let get_json = ord.run_in_process(["config", "get", "max_new_file_size", "--json"]);
    assert_eq!(get_json.status.code(), Some(0), "{}", stderr(&get_json));
    assert_eq!(
        stdout(&get_json),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":true,\"data\":{\"key\":\"max_new_file_size\",\"value\":1048576,\"mutable\":true}}\n"
    );
}

#[test]
fn config_rejects_immutable_keys_and_invalid_values_without_modifying_disk() {
    let ord = OrdHarness::shared("config-reject");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let before = fs::read(ord.work().join(".ord/config")).unwrap();

    for (key, value) in [
        ("format", "2"),
        ("repository", "00000000000000000000000000000000"),
        ("hash", "sha512"),
        ("profile", "strict"),
        ("case_insensitive", "true"),
        ("normalization", "hfs"),
    ] {
        let out = ord.run_in_process(["config", "set", key, value]);
        assert_eq!(out.status.code(), Some(1), "set {key}={value}");
        assert!(
            stderr(&out).contains("cannot be changed after repository initialization"),
            "set {key}: {}",
            stderr(&out)
        );

        let unset = ord.run_in_process(["config", "unset", key]);
        assert_eq!(unset.status.code(), Some(1), "unset {key}");
    }

    for bad_value in ["-1", "abc", "", "99999999999999999999999999999"] {
        let out = ord.run_in_process(["config", "set", "max_new_file_size", bad_value]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "set max_new_file_size={bad_value}: stderr={}",
            stderr(&out)
        );
    }

    for bad_value in ["1", "0", "yes", "no", "TRUE", ""] {
        let out = ord.run_in_process(["config", "set", "git_provenance_trailers", bad_value]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "set git_provenance_trailers={bad_value}: stderr={}",
            stderr(&out)
        );
    }

    // Unknown key in JSON mode returns ordinality.cli.v1 error envelope.
    let unknown = ord.run_in_process(["config", "get", "does_not_exist", "--json"]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(unknown.stdout.is_empty());
    assert!(
        stderr(&unknown).starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":false,\"error\":{\"kind\":\"unknown_config_key\","
        ),
        "{}",
        stderr(&unknown)
    );

    let after = fs::read(ord.work().join(".ord/config")).unwrap();
    assert_eq!(before, after, ".ord/config must remain unchanged on errors");
    assert_no_config_temps(&ord.work());
}

#[test]
fn config_mergetool_set_get_unset_list_and_validation() {
    let ord = OrdHarness::shared("config-mergetool");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Unset by default.
    let get_default = ord.run_in_process(["config", "get", "mergetool"]);
    assert_eq!(
        get_default.status.code(),
        Some(0),
        "{}",
        stderr(&get_default)
    );
    assert_eq!(stdout(&get_default), "\n");

    let get_default_json = ord.run_in_process(["config", "get", "mergetool", "--json"]);
    assert_eq!(get_default_json.status.code(), Some(0));
    assert_eq!(
        stdout(&get_default_json),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":true,\"data\":{\"key\":\"mergetool\",\"value\":null,\"mutable\":true}}\n"
    );

    // Setting a valid preset persists to .ord/config and shows in list/get.
    let set = ord.run_in_process(["config", "set", "mergetool", "meld"]);
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));
    assert_eq!(stdout(&set), "mergetool = meld\n");
    assert_no_config_temps(&ord.work());

    let disk = fs::read(ord.work().join(".ord/config")).unwrap();
    let parsed = Config::parse(&disk).unwrap();
    assert_eq!(parsed.mergetool.as_deref(), Some("meld"));

    let list = ord.run_in_process(["config", "list"]);
    assert_eq!(list.status.code(), Some(0));
    assert!(
        stdout(&list).contains("mergetool = meld\n"),
        "{}",
        stdout(&list)
    );

    let list_json = ord.run_in_process(["config", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0));
    assert!(
        stdout(&list_json).contains("\"mergetool\":\"meld\""),
        "{}",
        stdout(&list_json)
    );

    // Invalid mergetool value is rejected without modifying .ord/config.
    let before_bad = fs::read(ord.work().join(".ord/config")).unwrap();
    for bad_val in ["", "not_a_tool", "meld --flag"] {
        let bad = ord.run_in_process(["config", "set", "mergetool", bad_val]);
        assert_eq!(bad.status.code(), Some(1), "bad mergetool={bad_val}");
    }
    assert_eq!(
        fs::read(ord.work().join(".ord/config")).unwrap(),
        before_bad
    );

    // Unset clears mergetool from .ord/config.
    let unset = ord.run_in_process(["config", "unset", "mergetool"]);
    assert_eq!(unset.status.code(), Some(0), "{}", stderr(&unset));
    let disk_after = fs::read(ord.work().join(".ord/config")).unwrap();
    let parsed_after = Config::parse(&disk_after).unwrap();
    assert_eq!(parsed_after.mergetool, None);
    assert!(
        !String::from_utf8_lossy(&disk_after).contains("mergetool"),
        "{}",
        String::from_utf8_lossy(&disk_after)
    );
}

#[test]
fn config_supports_mutable_hook_keys_and_validates_values() {
    let ord = OrdHarness::new("config-hooks");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Defaults: pre_save_hook is null/empty, allow_tracked_pre_save_hook and
    // git_pre_commit_hook are false.
    let get_tracked = ord.run_in_process(["config", "get", "allow_tracked_pre_save_hook"]);
    assert_eq!(
        get_tracked.status.code(),
        Some(0),
        "{}",
        stderr(&get_tracked)
    );
    assert_eq!(stdout(&get_tracked), "false\n");

    let get_git = ord.run_in_process(["config", "get", "git_pre_commit_hook"]);
    assert_eq!(get_git.status.code(), Some(0), "{}", stderr(&get_git));
    assert_eq!(stdout(&get_git), "false\n");

    let get_hook_json = ord.run_in_process(["config", "get", "pre_save_hook", "--json"]);
    assert_eq!(
        get_hook_json.status.code(),
        Some(0),
        "{}",
        stderr(&get_hook_json)
    );
    assert_eq!(
        stdout(&get_hook_json),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":true,\"data\":{\"key\":\"pre_save_hook\",\"value\":null,\"mutable\":true}}\n"
    );

    // Set and read back hook keys.
    let set_hook = ord.run_in_process(["config", "set", "pre_save_hook", "echo ok"]);
    assert_eq!(set_hook.status.code(), Some(0), "{}", stderr(&set_hook));
    assert_eq!(stdout(&set_hook), "pre_save_hook = echo ok\n");

    let set_tracked = ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "true"]);
    assert_eq!(
        set_tracked.status.code(),
        Some(0),
        "{}",
        stderr(&set_tracked)
    );
    assert_eq!(stdout(&set_tracked), "allow_tracked_pre_save_hook = true\n");

    let set_git = ord.run_in_process(["config", "set", "git_pre_commit_hook", "true"]);
    assert_eq!(set_git.status.code(), Some(0), "{}", stderr(&set_git));
    assert_eq!(stdout(&set_git), "git_pre_commit_hook = true\n");

    let set_git_hooks = ord.run_in_process(["config", "set", "git_hooks", "true"]);
    assert_eq!(
        set_git_hooks.status.code(),
        Some(0),
        "{}",
        stderr(&set_git_hooks)
    );
    assert_eq!(stdout(&set_git_hooks), "git_hooks = true\n");

    let set_pre_push = ord.run_in_process(["config", "set", "git_pre_push_hook", "true"]);
    assert_eq!(
        set_pre_push.status.code(),
        Some(0),
        "{}",
        stderr(&set_pre_push)
    );
    assert_eq!(stdout(&set_pre_push), "git_pre_push_hook = true\n");

    let set_commit_msg = ord.run_in_process(["config", "set", "commit_msg_hook", "echo msg"]);
    assert_eq!(
        set_commit_msg.status.code(),
        Some(0),
        "{}",
        stderr(&set_commit_msg)
    );
    assert_eq!(stdout(&set_commit_msg), "commit_msg_hook = echo msg\n");

    let set_post_save = ord.run_in_process(["config", "set", "post_save_hook", "echo post"]);
    assert_eq!(
        set_post_save.status.code(),
        Some(0),
        "{}",
        stderr(&set_post_save)
    );
    assert_eq!(stdout(&set_post_save), "post_save_hook = echo post\n");

    let set_pre_push_cmd = ord.run_in_process(["config", "set", "pre_push_hook", "echo push"]);
    assert_eq!(
        set_pre_push_cmd.status.code(),
        Some(0),
        "{}",
        stderr(&set_pre_push_cmd)
    );
    assert_eq!(stdout(&set_pre_push_cmd), "pre_push_hook = echo push\n");

    let set_allow_all = ord.run_in_process(["config", "set", "allow_tracked_hooks", "true"]);
    assert_eq!(
        set_allow_all.status.code(),
        Some(0),
        "{}",
        stderr(&set_allow_all)
    );
    assert_eq!(stdout(&set_allow_all), "allow_tracked_hooks = true\n");

    let set_timeout = ord.run_in_process(["config", "set", "hook_timeout_seconds", "12"]);
    assert_eq!(
        set_timeout.status.code(),
        Some(0),
        "{}",
        stderr(&set_timeout)
    );
    assert_eq!(stdout(&set_timeout), "hook_timeout_seconds = 12\n");

    let list_json = ord.run_in_process(["config", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    let list_text = stdout(&list_json);
    assert!(
        list_text.contains("\"pre_save_hook\":\"echo ok\""),
        "{list_text}"
    );
    assert!(
        list_text.contains("\"commit_msg_hook\":\"echo msg\""),
        "{list_text}"
    );
    assert!(
        list_text.contains("\"post_save_hook\":\"echo post\""),
        "{list_text}"
    );
    assert!(
        list_text.contains("\"pre_push_hook\":\"echo push\""),
        "{list_text}"
    );
    assert!(
        list_text.contains("\"allow_tracked_pre_save_hook\":true"),
        "{list_text}"
    );
    assert!(
        list_text.contains("\"allow_tracked_hooks\":true"),
        "{list_text}"
    );
    assert!(
        list_text.contains("\"git_pre_commit_hook\":true"),
        "{list_text}"
    );
    assert!(list_text.contains("\"git_hooks\":true"), "{list_text}");
    assert!(
        list_text.contains("\"git_pre_push_hook\":true"),
        "{list_text}"
    );
    assert!(
        list_text.contains("\"hook_timeout_seconds\":12"),
        "{list_text}"
    );

    // Invalid values are rejected without corrupting config.
    let bad_tracked = ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "yes"]);
    assert_eq!(bad_tracked.status.code(), Some(1));
    let bad_all = ord.run_in_process(["config", "set", "allow_tracked_hooks", "yes"]);
    assert_eq!(bad_all.status.code(), Some(1));
    let bad_bool = ord.run_in_process(["config", "set", "git_pre_commit_hook", "yes"]);
    assert_eq!(bad_bool.status.code(), Some(1));
    let bad_git_hooks = ord.run_in_process(["config", "set", "git_hooks", "yes"]);
    assert_eq!(bad_git_hooks.status.code(), Some(1));
    let bad_pre_push = ord.run_in_process(["config", "set", "git_pre_push_hook", "yes"]);
    assert_eq!(bad_pre_push.status.code(), Some(1));
    let bad_cmd = ord.run_in_process(["config", "set", "pre_save_hook", "   "]);
    assert_eq!(bad_cmd.status.code(), Some(1));
    let bad_timeout = ord.run(["config", "set", "hook_timeout_seconds", "-5"]);
    assert_eq!(bad_timeout.status.code(), Some(1));

    // Unset restores defaults and omits optional lines from rendered config.
    let unset_hook = ord.run_in_process(["config", "unset", "pre_save_hook"]);
    assert_eq!(unset_hook.status.code(), Some(0), "{}", stderr(&unset_hook));
    assert_eq!(
        ord.run_in_process(["config", "unset", "commit_msg_hook"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["config", "unset", "post_save_hook"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["config", "unset", "pre_push_hook"])
            .status
            .code(),
        Some(0)
    );
    let unset_tracked = ord.run_in_process(["config", "unset", "allow_tracked_pre_save_hook"]);
    assert_eq!(
        unset_tracked.status.code(),
        Some(0),
        "{}",
        stderr(&unset_tracked)
    );
    assert_eq!(
        stdout(&unset_tracked),
        "allow_tracked_pre_save_hook = false\n"
    );
    let unset_all = ord.run_in_process(["config", "unset", "allow_tracked_hooks"]);
    assert_eq!(unset_all.status.code(), Some(0), "{}", stderr(&unset_all));
    assert_eq!(stdout(&unset_all), "allow_tracked_hooks = false\n");
    let unset_git = ord.run_in_process(["config", "unset", "git_pre_commit_hook"]);
    assert_eq!(unset_git.status.code(), Some(0), "{}", stderr(&unset_git));
    assert_eq!(stdout(&unset_git), "git_pre_commit_hook = false\n");
    let unset_git_hooks = ord.run(["config", "unset", "git_hooks"]);
    assert_eq!(
        unset_git_hooks.status.code(),
        Some(0),
        "{}",
        stderr(&unset_git_hooks)
    );
    assert_eq!(stdout(&unset_git_hooks), "git_hooks = false\n");
    let unset_pre_push = ord.run(["config", "unset", "git_pre_push_hook"]);
    assert_eq!(
        unset_pre_push.status.code(),
        Some(0),
        "{}",
        stderr(&unset_pre_push)
    );
    assert_eq!(stdout(&unset_pre_push), "git_pre_push_hook = false\n");
    let unset_timeout = ord.run(["config", "unset", "hook_timeout_seconds"]);
    assert_eq!(
        unset_timeout.status.code(),
        Some(0),
        "{}",
        stderr(&unset_timeout)
    );
    assert_eq!(
        stdout(&unset_timeout),
        format!(
            "hook_timeout_seconds = {}\n",
            pqvcs_cli::repo::DEFAULT_HOOK_TIMEOUT_SECONDS
        )
    );

    let disk = fs::read(ord.work().join(".ord/config")).unwrap();
    let parsed = Config::parse(&disk).unwrap();
    assert_eq!(parsed.pre_save_hook, None);
    assert_eq!(parsed.commit_msg_hook, None);
    assert_eq!(parsed.post_save_hook, None);
    assert_eq!(parsed.pre_push_hook, None);
    assert!(!parsed.allow_tracked_pre_save_hook);
    assert!(!parsed.allow_tracked_hooks);
    assert!(!parsed.git_pre_commit_hook);
    assert!(!parsed.git_hooks);
    assert!(!parsed.git_pre_push_hook);
    assert_eq!(
        parsed.hook_timeout_seconds,
        pqvcs_cli::repo::DEFAULT_HOOK_TIMEOUT_SECONDS
    );
    assert_no_config_temps(&ord.work());
}

#[test]
fn proof_warrant_honors_c_and_r_from_external_directory() {
    let ord = OrdHarness::shared("ctx-proof-warrant");
    let caller = TestDir::new("ctx-warrant-caller");
    let repo_dir = ord.work().join("warrant-repo");
    let repo_str = repo_dir.to_str().unwrap();

    let init = run_in(&ord, caller.path(), &["init", "--no-git", repo_str]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let agent_script = if cfg!(windows) {
        vec!["cmd", "/C", "exit", "0"]
    } else {
        vec!["true"]
    };
    let mut agent_args = vec!["-R", repo_str, "agent", "--name", "bot", "--"];
    agent_args.extend(agent_script);
    let agent = run_in(&ord, caller.path(), &agent_args);
    assert_eq!(agent.status.code(), Some(0), "{}", stderr(&agent));

    let run_hex = fs::read_dir(repo_dir.join(".ord/runs"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .find(|name| name.len() == 32 && name.bytes().all(|b| b.is_ascii_hexdigit()))
        .expect("agent run delegation directory");

    fs::write(repo_dir.join("note.txt"), b"warrant target\n").unwrap();

    for (flag_name, flag) in [("C", "-C"), ("R", "-R")] {
        let warrant_name = format!("warrant-{flag_name}.acw");
        let out = run_in(
            &ord,
            caller.path(),
            &[
                flag,
                repo_str,
                "proof",
                "warrant",
                "--run",
                &run_hex,
                "--output",
                &warrant_name,
                "--json",
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} proof warrant: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        let text = stdout(&out);
        assert!(text.contains("\"warrant_id\":\""), "{flag_name}: {text}");
        assert!(
            text.contains(&format!("\"warrant_path\":\"{warrant_name}\"")),
            "{flag_name}: {text}"
        );
        if flag == "-R" {
            assert!(
                caller.path().join(&warrant_name).is_file(),
                "-R must resolve --output relative to caller cwd"
            );
            assert!(
                !repo_dir.join(&warrant_name).exists(),
                "-R must not write --output inside target repo"
            );
        } else {
            assert!(
                repo_dir.join(&warrant_name).is_file(),
                "-C must resolve --output relative to -C directory"
            );
            assert!(
                !caller.path().join(&warrant_name).exists(),
                "-C must not write --output inside caller cwd"
            );
        }
    }
}
