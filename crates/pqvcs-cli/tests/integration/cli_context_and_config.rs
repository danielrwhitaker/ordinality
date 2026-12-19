//! Integration tests for global `-C` / `-R`/`--repository` flags,
//! `ord init [<directory>]`, and `ord config`.

use std::fs;
use std::path::Path;

use pqvcs_cli::repo::{Config, DEFAULT_MAX_NEW_FILE_SIZE};

use crate::common::{Sor, TestDir};

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn run_in(sor: &Sor, cwd: &Path, args: &[&str]) -> std::process::Output {
    let mut cmd = sor.command(args);
    cmd.current_dir(cwd);
    cmd.output().unwrap()
}

fn assert_no_config_temps(repo_root: &Path) {
    let temps: Vec<_> = fs::read_dir(repo_root.join(".sor"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("config.tmp-"))
        .collect();
    assert!(temps.is_empty(), "stray config temp files: {temps:?}");
}

#[test]
fn c_and_r_cannot_be_combined_and_exit_2() {
    let sor = Sor::new("ctx-conflict");
    let out = sor.run(["-C", ".", "-R", ".", "status"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));

    let out = sor.run(["-C", ".", "--repository", ".", "status"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
}

#[test]
fn chained_c_flags_resolve_relative_to_previous_directory() {
    let sor = Sor::new("ctx-chain-c");
    let target = sor.work().join("a").join("b");
    fs::create_dir_all(&target).unwrap();

    let init = run_in(&sor, &target, &["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let out = sor.run(["-C", "a", "-C", "b", "status"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("working copy"), "{}", stdout(&out));
}

#[test]
fn nonexistent_or_file_c_and_r_do_not_walk_up_to_ancestor_repo() {
    let sor = Sor::new("ctx-no-walk");
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let file = sor.work().join("not-a-dir.txt");
    fs::write(&file, b"hello").unwrap();

    for args in [
        ["-C", "missing-subdir", "status"],
        ["-C", "not-a-dir.txt", "status"],
        ["-R", "missing-subdir", "status"],
        ["-R", "not-a-dir.txt", "status"],
    ] {
        let out = sor.run(args);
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
    let sor = Sor::new("init-path");
    let nested = sor.work().join("nested").join("new-repo");

    let out = sor.run(["init", "--no-git", "nested/new-repo"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out), "initialized ord repository\n");
    assert!(nested.join(".sor").is_dir());
    assert!(nested.join(".sor/config").is_file());
    assert!(
        !sor.work().join(".sor").exists(),
        "caller directory must not be initialized"
    );

    let verify = sor.run(["-R", "nested/new-repo", "verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));

    // -C parent init child initializes parent/child.
    let parent = sor.work().join("parent");
    fs::create_dir_all(&parent).unwrap();
    let out = sor.run(["-C", "parent", "init", "--no-git", "child"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(parent.join("child").join(".sor").is_dir());

    // Reject a regular file target.
    let file = sor.work().join("blocking-file");
    fs::write(&file, b"not a directory").unwrap();
    let fail = sor.run(["init", "--no-git", "blocking-file"]);
    assert_eq!(fail.status.code(), Some(1));
    assert!(!stderr(&fail).is_empty());
}

#[test]
fn all_repo_aware_commands_work_via_c_and_r_from_external_directory() {
    let sor = Sor::new("ctx-all-cmds");
    let caller = TestDir::new("ctx-caller");
    let repo_dir = sor.work().join("target-repo");
    let sub_dir = repo_dir.join("sub");
    let repo_str = repo_dir.to_str().unwrap();
    let sub_str = sub_dir.to_str().unwrap();

    // Initialize repo via positional directory from caller dir.
    let init = run_in(&sor, caller.path(), &["init", "--no-git", repo_str]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    fs::create_dir_all(&sub_dir).unwrap();
    fs::write(sub_dir.join("note.txt"), b"v1\n").unwrap();

    for (flag_name, flag) in [("C", "-C"), ("R", "-R")] {
        // 1. status
        let out = run_in(&sor, caller.path(), &[flag, repo_str, "status"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} status: {}",
            stderr(&out)
        );

        // 2. save
        fs::write(sub_dir.join("note.txt"), format!("v-{flag_name}\n")).unwrap();
        let out = run_in(
            &sor,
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
        let out = run_in(&sor, caller.path(), &[flag, sub_str, "log", "note.txt"]);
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
        let out = run_in(&sor, caller.path(), &[flag, sub_str, "who", "note.txt"]);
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
        let out = run_in(&sor, caller.path(), &[flag, repo_str, "verify", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} verify: {}",
            stderr(&out)
        );
        assert!(stdout(&out).contains("\"ok\":true"), "{}", stdout(&out));

        // 6. restore
        fs::write(sub_dir.join("note.txt"), b"dirty\n").unwrap();
        let out = run_in(&sor, caller.path(), &[flag, sub_str, "restore", "note.txt"]);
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
        let out = run_in(&sor, caller.path(), &[flag, repo_str, "resolve", "--list"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} resolve: {}",
            stderr(&out)
        );
        assert_eq!(stdout(&out), "no conflicts\n");

        // 8. undo
        fs::write(sub_dir.join("temp.txt"), b"undo me\n").unwrap();
        let snap = run_in(&sor, caller.path(), &[flag, repo_str, "status"]);
        assert_eq!(snap.status.code(), Some(0), "{}", stderr(&snap));
        let out = run_in(&sor, caller.path(), &[flag, repo_str, "undo"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} undo: {}",
            stderr(&out)
        );
        assert!(!sub_dir.join("temp.txt").exists());

        // 9. git mapping --json
        let out = run_in(
            &sor,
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
            &sor,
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
        let out = run_in(&sor, caller.path(), &agent_args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_name} agent: {}",
            stderr(&out)
        );

        let ops_out = run_in(&sor, caller.path(), &[flag, repo_str, "log", "--ops"]);
        assert_eq!(ops_out.status.code(), Some(0), "{}", stderr(&ops_out));
        let run_prefix = stdout(&ops_out)
            .lines()
            .find_map(|line| {
                let (_, rest) = line.split_once("agent ")?;
                rest.split_whitespace().next().map(str::to_owned)
            })
            .expect("agent run in log --ops");
        let undo_run = run_in(
            &sor,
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
            &sor,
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
        let out = run_in(&sor, caller.path(), &[flag, repo_str, "config", "list"]);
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
    let sor = Sor::new("ctx-rel-keydir");
    let caller = TestDir::new("ctx-key-caller");
    let rel_keys = caller.path().join("my-keys");
    fs::create_dir_all(&rel_keys).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&rel_keys, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let repo_dir = sor.work().join("external-repo");
    let repo_str = repo_dir.to_str().unwrap();

    // Initialize repo using relative PQVCS_KEY_DIR from caller cwd.
    let mut init_cmd = sor.command(["init", "--no-git", repo_str]);
    init_cmd
        .current_dir(caller.path())
        .env("PQVCS_KEY_DIR", "my-keys");
    let init = init_cmd.output().unwrap();
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Running -C and -R with relative PQVCS_KEY_DIR must still find caller/my-keys,
    // not repo_dir/my-keys.
    for flag in ["-C", "-R"] {
        let mut cmd = sor.command([flag, repo_str, "status"]);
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
    let sor = Sor::new("config-crud");
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // list text matches Config::parse round-trip.
    let list = sor.run(["config", "list"]);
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
    ] {
        let out = sor.run(["config", "get", key]);
        assert_eq!(out.status.code(), Some(0), "get {key}: {}", stderr(&out));
        assert!(!stdout(&out).trim().is_empty(), "empty value for {key}");
    }
    let size = sor.run(["config", "get", "max_new_file_size"]);
    assert_eq!(stdout(&size), "1048576\n");

    // path prints .sor/config.
    let path_out = sor.run(["config", "path"]);
    assert_eq!(path_out.status.code(), Some(0), "{}", stderr(&path_out));
    assert!(
        stdout(&path_out).trim().ends_with(".sor/config")
            || stdout(&path_out).trim().ends_with(".sor\\config"),
        "{}",
        stdout(&path_out)
    );

    // set max_new_file_size 0 and verify on disk + round-trip.
    let set = sor.run(["config", "set", "max_new_file_size", "0"]);
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));
    assert_eq!(stdout(&set), "max_new_file_size = 0\n");
    assert_no_config_temps(&sor.work());
    let disk = fs::read(sor.work().join(".sor/config")).unwrap();
    let parsed_after_set = Config::parse(&disk).unwrap();
    assert_eq!(parsed_after_set.max_new_file_size, 0);

    // unset max_new_file_size restores DEFAULT_MAX_NEW_FILE_SIZE.
    let unset = sor.run(["config", "unset", "max_new_file_size"]);
    assert_eq!(unset.status.code(), Some(0), "{}", stderr(&unset));
    assert_eq!(stdout(&unset), "max_new_file_size = 1048576\n");
    assert_no_config_temps(&sor.work());
    let disk = fs::read(sor.work().join(".sor/config")).unwrap();
    let parsed_after_unset = Config::parse(&disk).unwrap();
    assert_eq!(
        parsed_after_unset.max_new_file_size,
        DEFAULT_MAX_NEW_FILE_SIZE
    );

    // JSON envelopes for list and get.
    let list_json = sor.run(["config", "list", "--json"]);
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
    ] {
        assert!(list_text.contains(field), "missing {field}: {list_text}");
    }
    assert!(list_text.ends_with("}}\n"), "{list_text}");

    let get_json = sor.run(["config", "get", "max_new_file_size", "--json"]);
    assert_eq!(get_json.status.code(), Some(0), "{}", stderr(&get_json));
    assert_eq!(
        stdout(&get_json),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":true,\"data\":{\"key\":\"max_new_file_size\",\"value\":1048576,\"mutable\":true}}\n"
    );
}

#[test]
fn config_rejects_immutable_keys_and_invalid_values_without_modifying_disk() {
    let sor = Sor::new("config-reject");
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let before = fs::read(sor.work().join(".sor/config")).unwrap();

    for (key, value) in [
        ("format", "2"),
        ("repository", "00000000000000000000000000000000"),
        ("hash", "sha512"),
        ("profile", "strict"),
        ("case_insensitive", "true"),
        ("normalization", "hfs"),
    ] {
        let out = sor.run(["config", "set", key, value]);
        assert_eq!(out.status.code(), Some(1), "set {key}={value}");
        assert!(
            stderr(&out).contains("cannot be changed after repository initialization"),
            "set {key}: {}",
            stderr(&out)
        );

        let unset = sor.run(["config", "unset", key]);
        assert_eq!(unset.status.code(), Some(1), "unset {key}");
    }

    for bad_value in ["-1", "abc", "", "99999999999999999999999999999"] {
        let out = sor.run(["config", "set", "max_new_file_size", bad_value]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "set max_new_file_size={bad_value}: stderr={}",
            stderr(&out)
        );
    }

    // Unknown key in JSON mode returns ordinality.cli.v1 error envelope.
    let unknown = sor.run(["config", "get", "does_not_exist", "--json"]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(unknown.stdout.is_empty());
    assert!(
        stderr(&unknown).starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":false,\"error\":{\"kind\":\"unknown_config_key\","
        ),
        "{}",
        stderr(&unknown)
    );

    let after = fs::read(sor.work().join(".sor/config")).unwrap();
    assert_eq!(before, after, ".sor/config must remain unchanged on errors");
    assert_no_config_temps(&sor.work());
}
