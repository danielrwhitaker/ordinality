//! CLI integration tests for `ord agent list` and `ord agent show`.

use std::fs::{self, File, OpenOptions};

use pqvcs_cli::keys::{publish_delegation, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::scan;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::{
    agent_signer as build_agent_signer, current_view, init_repo, with_write_repo, OrdHarness,
};

fn agent_signer(repo: &Repo, device: &Signer, run: [u8; 16], workload: &[u8]) -> Signer {
    build_agent_signer(repo, device, run, workload, true)
}

fn create_active_file(ord: &OrdHarness, run: &[u8; 16], lock: bool) -> File {
    let dir = ord.work().join(".ord/runs").join(hex::encode(run));
    fs::create_dir_all(&dir).unwrap();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("active"))
        .unwrap();
    if lock {
        file.try_lock().unwrap();
    }
    file
}

fn snapshot_work(repo: &Repo, idx: &mut OpIndex, signer: &Signer) {
    let scan::RevisionScan { changed, state, .. } = scan::scan_revision(repo, idx, &[]).unwrap();
    if let Some((view, rev)) = changed {
        record(repo, idx, signer, op_type::SNAPSHOT, &view, &[rev], None).unwrap();
    }
    state.save(repo).unwrap();
}

#[test]
fn agent_list_classifies_active_ended_closed_and_dead_runs_read_only() {
    let ord = OrdHarness::shared("agent-list-statuses");
    init_repo(&ord);

    // Empty repository emits no header row in plain-text mode.
    let empty_list = ord.run_in_process(["agent", "list"]);
    assert_eq!(empty_list.status.code(), Some(0));
    assert!(
        empty_list.stdout.is_empty(),
        "expected empty stdout when no runs exist, got: {}",
        String::from_utf8_lossy(&empty_list.stdout)
    );

    let ended_run = [0x11; 16];
    let closed_run = [0x22; 16];
    let dead_run = [0x33; 16];
    let active_run = [0x44; 16];

    with_write_repo(&ord, |repo, idx, device| {
        // 1. Ended run with 1 file change (3 ops: start, snapshot, end).
        let a1 = agent_signer(repo, device, ended_run, b"local:ended-bot");
        let v = current_view(repo, idx);
        record(repo, idx, &a1, op_type::RUN_START, &v, &[], None).unwrap();
        fs::write(ord.work().join("ended.txt"), b"hello\n").unwrap();
        snapshot_work(repo, idx, &a1);
        let v = current_view(repo, idx);
        record(repo, idx, &a1, op_type::RUN_END, &v, &[], None).unwrap();

        // 2. Closed run (2 ops: start, run_closed).
        let a2 = agent_signer(repo, device, closed_run, b"local:closed-bot");
        let v = current_view(repo, idx);
        let start2 = record(repo, idx, &a2, op_type::RUN_START, &v, &[], None).unwrap();
        let v = current_view(repo, idx);
        record(
            repo,
            idx,
            device,
            op_type::RUN_CLOSED,
            &v,
            &[],
            Some(&start2),
        )
        .unwrap();

        // 3. Dead run (open in log, unlocked active file).
        let a3 = agent_signer(repo, device, dead_run, b"local:dead-bot");
        let v = current_view(repo, idx);
        record(repo, idx, &a3, op_type::RUN_START, &v, &[], None).unwrap();
        drop(create_active_file(&ord, &dead_run, false));

        // 4. Active run (open in log, active lock held below).
        let a4 = agent_signer(repo, device, active_run, b"local:active-bot");
        let v = current_view(repo, idx);
        record(repo, idx, &a4, op_type::RUN_START, &v, &[], None).unwrap();
    });

    let _active_lock = create_active_file(&ord, &active_run, true);
    let oplog_path = ord.work().join(".ord/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // Unfiltered list: header row followed by newest-first run rows.
    let list = ord.run_in_process(["agent", "list"]);
    assert_eq!(
        list.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&list.stderr)
    );
    let stdout = String::from_utf8(list.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 5, "{stdout}");
    let header_cols: Vec<&str> = lines[0].split_whitespace().collect();
    assert_eq!(
        header_cols,
        vec!["RUN", "STATUS", "STARTED", "ENDED", "DURATION", "OPS", "WORKLOAD", "SUMMARY"],
        "unexpected header row: {}",
        lines[0]
    );
    assert!(
        lines[1].starts_with("44444444")
            && lines[1].contains("active")
            && lines[1].contains("local:active-bot"),
        "{}",
        lines[1]
    );
    assert!(
        lines[2].starts_with("33333333")
            && lines[2].contains("dead")
            && lines[2].contains("local:dead-bot"),
        "{}",
        lines[2]
    );
    assert!(
        lines[3].starts_with("22222222")
            && lines[3].contains("closed")
            && lines[3].contains("local:closed-bot")
            && lines[3].contains("2 ops"),
        "{}",
        lines[3]
    );
    assert!(
        lines[4].starts_with("11111111")
            && lines[4].contains("ended")
            && lines[4].contains("local:ended-bot")
            && lines[4].contains("3 ops"),
        "{}",
        lines[4]
    );

    // Status filter + -n limit.
    for (status, prefix) in [
        ("active", "44444444"),
        ("dead", "33333333"),
        ("closed", "22222222"),
        ("ended", "11111111"),
    ] {
        let filtered = ord.run_in_process(["agent", "list", "--status", status]);
        assert_eq!(filtered.status.code(), Some(0));
        let text = String::from_utf8(filtered.stdout).unwrap();
        let filtered_lines: Vec<&str> = text.lines().collect();
        assert_eq!(filtered_lines.len(), 2, "status={status}: {text}");
        assert!(
            filtered_lines[0].starts_with("RUN"),
            "status={status}: {text}"
        );
        assert!(
            filtered_lines[1].starts_with(prefix),
            "status={status}: {text}"
        );
    }

    let limited = ord.run_in_process(["agent", "list", "-n", "2"]);
    assert_eq!(limited.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(limited.stdout).unwrap().lines().count(),
        3
    );

    // JSON output.
    let json = ord.run_in_process(["agent", "list", "--json"]);
    assert_eq!(
        json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    assert!(json.stderr.is_empty());
    let json_text = String::from_utf8(json.stdout).unwrap();
    assert!(
        json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent list\",\"ok\":true,\"data\":{\"runs\":["
        ),
        "{json_text}"
    );
    for needle in [
        "\"status\":\"active\"",
        "\"status\":\"dead\"",
        "\"status\":\"closed\"",
        "\"status\":\"ended\"",
        "\"workload\":\"local:ended-bot\"",
        "\"operations\":3",
    ] {
        assert!(json_text.contains(needle), "missing {needle}: {json_text}");
    }

    // Read-only guarantee: .ord/oplog is byte-identical.
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
}

#[test]
fn agent_show_displays_metadata_changed_files_and_errors() {
    let ord = OrdHarness::shared("agent-show");
    init_repo(&ord);

    let run_a = [0xaa, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let run_b = [0xaa, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    with_write_repo(&ord, |repo, idx, device| {
        fs::write(ord.work().join("modified.txt"), b"before\n").unwrap();
        fs::write(ord.work().join("removed.txt"), b"bye\n").unwrap();
        snapshot_work(repo, idx, device);

        let a = agent_signer(repo, device, run_a, b"local:inspector");
        let v = current_view(repo, idx);
        record(repo, idx, &a, op_type::RUN_START, &v, &[], None).unwrap();

        fs::write(ord.work().join("modified.txt"), b"after\n").unwrap();
        fs::write(ord.work().join("added.txt"), b"new\n").unwrap();
        fs::remove_file(ord.work().join("removed.txt")).unwrap();
        snapshot_work(repo, idx, &a);

        // Interleaved device edit should NOT be attributed to run_a.
        fs::write(ord.work().join("device_only.txt"), b"device\n").unwrap();
        snapshot_work(repo, idx, device);

        let v = current_view(repo, idx);
        record(repo, idx, &a, op_type::RUN_END, &v, &[], None).unwrap();

        // Second run sharing prefix "aa" to test ambiguity.
        let b = agent_signer(repo, device, run_b, b"local:other");
        let v = current_view(repo, idx);
        record(repo, idx, &b, op_type::RUN_START, &v, &[], None).unwrap();
        let v = current_view(repo, idx);
        record(repo, idx, &b, op_type::RUN_END, &v, &[], None).unwrap();
    });

    let oplog_path = ord.work().join(".ord/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // Human output.
    let show = ord.run_in_process(["agent", "show", "aa01"]);
    assert_eq!(
        show.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&show.stderr)
    );
    let text = String::from_utf8(show.stdout).unwrap();
    assert!(text.contains(&hex::encode(run_a)), "{text}");
    assert!(text.contains("workload:   local:inspector"), "{text}");
    assert!(text.contains("status:     ended\n"), "{text}");
    assert!(text.contains("duration:   "), "{text}");
    assert!(text.contains("operations: 3"), "{text}");
    assert!(text.contains("  A  added.txt  (+1/-0)\n"), "{text}");
    assert!(text.contains("  M  modified.txt  (+1/-1)\n"), "{text}");
    assert!(text.contains("  D  removed.txt  (+0/-1)\n"), "{text}");
    assert!(text.contains("timeline (3):\n"), "{text}");
    assert!(text.contains("run start"), "{text}");
    assert!(text.contains("snapshot"), "{text}");
    assert!(text.contains("run end"), "{text}");
    assert!(!text.contains("device_only.txt"), "{text}");

    // JSON output.
    let json = ord.run_in_process(["agent", "show", "aa01", "--json"]);
    assert_eq!(
        json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    assert!(json.stderr.is_empty());
    let json_text = String::from_utf8(json.stdout).unwrap();
    assert!(
        json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent show\",\"ok\":true,\"data\":{"
        ),
        "{json_text}"
    );
    for needle in [
        "\"undone\":false",
        "\"duration_secs\":",
        "\"changed_paths\":[\"added.txt\",\"modified.txt\",\"removed.txt\"]",
        "\"changes\":[{\"path\":\"added.txt\",\"action\":\"added\",\"added_lines\":1,\"removed_lines\":0,\"binary\":false},{\"path\":\"modified.txt\",\"action\":\"modified\",\"added_lines\":1,\"removed_lines\":1,\"binary\":false},{\"path\":\"removed.txt\",\"action\":\"deleted\",\"added_lines\":0,\"removed_lines\":1,\"binary\":false}]",
        "\"timeline\":[",
        "\"op_type\":\"run start\"",
        "\"op_type\":\"snapshot\"",
        "\"op_type\":\"run end\"",
    ] {
        assert!(json_text.contains(needle), "missing {needle}: {json_text}");
    }

    // Unknown prefix (human + JSON).
    let unknown = ord.run_in_process(["agent", "show", "deadbeef"]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown agent run deadbeef"));

    let unknown_json = ord.run_in_process(["agent", "show", "deadbeef", "--json"]);
    assert_eq!(unknown_json.status.code(), Some(1));
    assert!(unknown_json.stdout.is_empty());
    let err_text = String::from_utf8(unknown_json.stderr).unwrap();
    assert!(
        err_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent show\",\"ok\":false,\"error\":{\"kind\":\"unknown_run\","
        ),
        "{err_text}"
    );

    // Ambiguous prefix (human + JSON).
    let ambiguous = ord.run_in_process(["agent", "show", "aa"]);
    assert_eq!(ambiguous.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("ambiguous agent run prefix"));

    let ambiguous_json = ord.run_in_process(["agent", "show", "aa", "--json"]);
    assert_eq!(ambiguous_json.status.code(), Some(1));
    assert!(ambiguous_json.stdout.is_empty());
    let amb_err = String::from_utf8(ambiguous_json.stderr).unwrap();
    assert!(
        amb_err.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent show\",\"ok\":false,\"error\":{\"kind\":\"kernel_error\","
        ),
        "{amb_err}"
    );

    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
}

#[test]
fn agent_list_and_show_escape_untrusted_workload_and_paths() {
    let ord = OrdHarness::shared("agent-escape");
    init_repo(&ord);

    let run = [0x55; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run, b"local:bad\x1b[31m\nname");
        let view = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &view, &[], None).unwrap();

        // Store a Tree containing a control-byte filename directly so this test
        // works identically on every OS filesystem.
        let blob = pqvcs_kernel::chunk::store_file(
            repo.store(),
            repo.config().hash,
            b"x",
            &pqvcs_kernel::chunk::ChunkerParams::default(),
        )
        .unwrap();
        let tree = Tree::new(vec![TreeEntry {
            name: b"evil\x1b[31m\nfile".to_vec(),
            kind: EntryKind::File,
            target: blob,
        }])
        .unwrap();
        let tree_id = repo.store().put(&tree.encode().unwrap()).unwrap();
        let cur_change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        let next_change = Change {
            id: cur_change.id,
            parents: cur_change.parents,
            predecessors: vec![view.working_copy.clone()],
            tree: tree_id,
            description: vec![],
            time: SystemClock.now(),
        };
        let rev = repo.store().put(&next_change.encode().unwrap()).unwrap();
        let next_view = View::new(rev.clone(), vec![]).unwrap();
        record(
            repo,
            idx,
            &agent,
            op_type::SNAPSHOT,
            &next_view,
            &[rev],
            None,
        )
        .unwrap();
        record(repo, idx, &agent, op_type::RUN_END, &next_view, &[], None).unwrap();
    });

    let list = ord.run_in_process(["agent", "list"]);
    assert_eq!(list.status.code(), Some(0));
    let list_text = String::from_utf8(list.stdout).unwrap();
    assert!(!list_text.contains('\x1b'), "{list_text}");
    assert!(
        list_text.contains(r"local:bad\x1b[31m\x0aname"),
        "{list_text}"
    );

    let show = ord.run_in_process(["agent", "show", "55555555"]);
    assert_eq!(show.status.code(), Some(0));
    let show_text = String::from_utf8(show.stdout).unwrap();
    assert!(!show_text.contains('\x1b'), "{show_text}");
    assert!(
        show_text.contains(r"local:bad\x1b[31m\x0aname"),
        "{show_text}"
    );
    assert!(show_text.contains(r"evil\x1b[31m\x0afile"), "{show_text}");
}

#[test]
fn agent_list_and_show_outside_repo_emit_json_error_envelope() {
    let ord = OrdHarness::shared("agent-no-repo-json");
    for (args, cmd) in [
        (&["agent", "list", "--json"][..], "agent list"),
        (&["agent", "show", "abcd", "--json"][..], "agent show"),
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(out.stdout.is_empty(), "ord {args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(
            err.starts_with(&format!(
                "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"{cmd}\",\"ok\":false,\"error\":{{\"kind\":\"no_repository\","
            )),
            "ord {args:?}: {err}"
        );
    }
}

#[test]
fn agent_wrapper_invocation_and_usage_errors_still_work() {
    let ord = OrdHarness::shared("agent-wrapper-regression");
    init_repo(&ord);

    // Usage errors must still exit 2.
    for bad in [
        &["agent"][..],
        &["agent", "--name", "test"][..],
        &["agent", "--name", "test", "list"][..],
        &["agent", "--hours", "2", "show", "abcd"][..],
    ] {
        let out = ord.run_in_process(bad);
        assert_eq!(out.status.code(), Some(2), "ord {bad:?}");
    }

    // Existing `ord agent --name test -- true` continues to work.
    #[cfg(unix)]
    {
        let out = ord.run(["agent", "--name", "test", "--", "true"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let list = ord.run_in_process(["agent", "list"]);
        assert_eq!(list.status.code(), Some(0));
        let text = String::from_utf8(list.stdout).unwrap();
        assert!(
            text.contains("local:test") && text.contains("ended"),
            "{text}"
        );
    }
}

#[test]
fn agent_show_displays_active_scope_and_deny_patterns_in_text_and_json() {
    let ord = OrdHarness::shared("agent-show-scopes");
    init_repo(&ord);

    let run = [0xbc; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let Signer::Device(device_key) = device else {
            panic!("fixture signer is not a device");
        };
        let key = KeyPair::generate(repo.config().profile).unwrap();
        let now = SystemClock.now();
        let delegation = DelegationRecord {
            delegator: device_key.key_id(),
            agent_public_key: key.public().clone(),
            workload: b"local:scoped-bot".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: repo.config().repository.to_vec(),
                patterns: vec![
                    b"crates/**".to_vec(),
                    b"docs/**".to_vec(),
                    b"!Cargo.lock".to_vec(),
                    b"!.github/**".to_vec(),
                ],
                actions: vec![ActionType::Land],
            }],
            not_before: now,
            expiry: now + 3_600_000,
        };
        let delegation =
            SignedRecord::sign(&delegation, device_key, repo.config().profile).unwrap();
        publish_delegation(repo, &run, &delegation, device_key.public()).unwrap();
        let delegation_id = delegation.entry_id(repo.config().hash);
        let agent = Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        };
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
    });

    let show = ord.run_in_process(["agent", "show", "bcbcbcbc"]);
    assert_eq!(
        show.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&show.stderr)
    );
    let text = String::from_utf8(show.stdout).unwrap();
    assert!(text.contains("scope:      crates/**, docs/**"), "{text}");
    assert!(
        text.contains("deny:       Cargo.lock, .github/**"),
        "{text}"
    );

    let json = ord.run_in_process(["agent", "show", "bcbcbcbc", "--json"]);
    assert_eq!(
        json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    let json_text = String::from_utf8(json.stdout).unwrap();
    assert!(
        json_text.contains("\"scope\":[\"crates/**\",\"docs/**\"]"),
        "{json_text}"
    );
    assert!(
        json_text.contains("\"deny_paths\":[\"Cargo.lock\",\".github/**\"]"),
        "{json_text}"
    );
}

#[test]
fn agent_list_and_show_display_undone_badge_after_undo_run_and_clear_on_redo() {
    let ord = OrdHarness::shared("agent-undo-badge");
    init_repo(&ord);

    let run = [0xbb; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run, b"local:undo-bot");
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
        fs::write(ord.work().join("note.txt"), b"from agent\n").unwrap();
        snapshot_work(repo, idx, &agent);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
    });

    // Before undo: no [undone] badge.
    let list_before = ord.run_in_process(["agent", "list"]);
    assert_eq!(list_before.status.code(), Some(0));
    let list_before_text = String::from_utf8(list_before.stdout).unwrap();
    assert!(!list_before_text.contains("[undone]"), "{list_before_text}");

    // Undo the run via `ord undo --run`.
    let undo = ord.run_in_process(["undo", "--run", "bbbbbbbb", "--yes"]);
    assert_eq!(
        undo.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&undo.stderr)
    );

    // After undo: [undone] appears in both list and show, and JSON has undone:true.
    let list_after = ord.run_in_process(["agent", "list"]);
    assert_eq!(list_after.status.code(), Some(0));
    let list_after_text = String::from_utf8(list_after.stdout).unwrap();
    assert!(
        list_after_text.contains("bbbbbbbb") && list_after_text.contains("[undone]"),
        "{list_after_text}"
    );

    let list_json = ord.run_in_process(["agent", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0));
    let list_json_text = String::from_utf8(list_json.stdout).unwrap();
    assert!(
        list_json_text.contains("\"undone\":true"),
        "{list_json_text}"
    );

    let show_after = ord.run_in_process(["agent", "show", "bbbbbbbb"]);
    assert_eq!(show_after.status.code(), Some(0));
    let show_after_text = String::from_utf8(show_after.stdout).unwrap();
    assert!(
        show_after_text.contains("status:     ended [undone]"),
        "{show_after_text}"
    );

    let show_json = ord.run_in_process(["agent", "show", "bbbbbbbb", "--json"]);
    assert_eq!(show_json.status.code(), Some(0));
    let show_json_text = String::from_utf8(show_json.stdout).unwrap();
    assert!(
        show_json_text.contains("\"undone\":true"),
        "{show_json_text}"
    );

    // Undoing the `undo --run` operation (redo) clears the [undone] badge.
    let redo = ord.run_in_process(["undo"]);
    assert_eq!(
        redo.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&redo.stderr)
    );

    let list_redo = ord.run_in_process(["agent", "list"]);
    assert_eq!(list_redo.status.code(), Some(0));
    let list_redo_text = String::from_utf8(list_redo.stdout).unwrap();
    assert!(!list_redo_text.contains("[undone]"), "{list_redo_text}");

    let show_redo = ord.run_in_process(["agent", "show", "bbbbbbbb"]);
    assert_eq!(show_redo.status.code(), Some(0));
    let show_redo_text = String::from_utf8(show_redo.stdout).unwrap();
    assert!(
        show_redo_text.contains("status:     ended\n"),
        "{show_redo_text}"
    );
}

#[test]
fn agent_show_renders_binary_symlink_and_escaped_timeline_descriptions() {
    let ord = OrdHarness::shared("agent-show-binary-symlink-desc");
    init_repo(&ord);

    let run = [0xcc; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run, b"local:media-bot");
        let view = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &view, &[], None).unwrap();

        let params = pqvcs_kernel::chunk::ChunkerParams::default();
        let hash = repo.config().hash;
        let bin_blob =
            pqvcs_kernel::chunk::store_file(repo.store(), hash, b"\x89PNG\x00\x01", &params)
                .unwrap();
        let sym_blob =
            pqvcs_kernel::chunk::store_file(repo.store(), hash, b"dest.txt", &params).unwrap();
        let tree = Tree::new(vec![
            TreeEntry {
                name: b"img.png".to_vec(),
                kind: EntryKind::File,
                target: bin_blob,
            },
            TreeEntry {
                name: b"link.sym".to_vec(),
                kind: EntryKind::Symlink,
                target: sym_blob,
            },
        ])
        .unwrap();
        let tree_id = repo.store().put(&tree.encode().unwrap()).unwrap();
        let cur_change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        let next_change = Change {
            id: cur_change.id,
            parents: cur_change.parents,
            predecessors: vec![view.working_copy.clone()],
            tree: tree_id,
            description: b"add assets\x1b[31m\nnext".to_vec(),
            time: SystemClock.now(),
        };
        let rev = repo.store().put(&next_change.encode().unwrap()).unwrap();
        let next_view = View::new(rev.clone(), vec![]).unwrap();
        record(
            repo,
            idx,
            &agent,
            op_type::SNAPSHOT,
            &next_view,
            &[rev],
            None,
        )
        .unwrap();
        record(repo, idx, &agent, op_type::RUN_END, &next_view, &[], None).unwrap();
    });

    let show = ord.run_in_process(["agent", "show", "cccccccc"]);
    assert_eq!(show.status.code(), Some(0));
    let text = String::from_utf8(show.stdout).unwrap();
    assert!(!text.contains('\x1b'), "{text}");
    assert!(text.contains("  A  img.png  (binary)\n"), "{text}");
    assert!(text.contains("  A  link.sym\n"), "{text}");
    assert!(text.contains(r"add assets\x1b[31m\x0anext"), "{text}");

    let json = ord.run_in_process(["agent", "show", "cccccccc", "--json"]);
    assert_eq!(json.status.code(), Some(0));
    let json_text = String::from_utf8(json.stdout).unwrap();
    for needle in [
        "{\"path\":\"img.png\",\"action\":\"added\",\"added_lines\":null,\"removed_lines\":null,\"binary\":true}",
        "{\"path\":\"link.sym\",\"action\":\"added\",\"added_lines\":null,\"removed_lines\":null,\"binary\":false}",
        "\"op_type\":\"snapshot\"",
        "\"description\":\"add assets\\\\x1b[31m\\\\x0anext\"",
    ] {
        assert!(json_text.contains(needle), "missing {needle}: {json_text}");
    }
}

#[test]
fn agent_diff_and_show_stat_patch_cover_text_binary_symlink_executable_and_conflict() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide};

    let ord = OrdHarness::shared("agent-diff-and-show");
    init_repo(&ord);

    let run_a = [0xc1, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let run_b = [0xc1, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    with_write_repo(&ord, |repo, idx, device| {
        let put_blob = |bytes: &[u8]| {
            store_file(
                repo.store(),
                repo.config().hash,
                bytes,
                &ChunkerParams::default(),
            )
            .unwrap()
        };

        // Baseline tree with text, deleted, binary, mode-change, and symlink entries.
        let before_src = Tree::new(vec![TreeEntry {
            name: b"app.rs".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"fn main() {\n    println!(\"v1\");\n}\n"),
        }])
        .unwrap();
        let before_src_id = repo.store().put(&before_src.encode().unwrap()).unwrap();

        let before_tree = Tree::new(vec![
            TreeEntry {
                name: b"bin.dat".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"\x00\x01\x02before"),
            },
            TreeEntry {
                name: b"old.txt".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"remove me\n"),
            },
            TreeEntry {
                name: b"script.sh".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"#!/bin/sh\necho hi\n"),
            },
            TreeEntry {
                name: b"src".to_vec(),
                kind: EntryKind::Directory,
                target: before_src_id,
            },
        ])
        .unwrap();
        let before_tree_id = repo.store().put(&before_tree.encode().unwrap()).unwrap();
        let init_view = current_view(repo, idx);
        let init_change =
            Change::decode(&repo.store().get(&init_view.working_copy).unwrap()).unwrap();
        let base_change = Change {
            id: init_change.id,
            parents: vec![init_view.working_copy.clone()],
            predecessors: vec![],
            tree: before_tree_id,
            description: b"baseline".to_vec(),
            time: SystemClock.now(),
        };
        let base_rev = repo.store().put(&base_change.encode().unwrap()).unwrap();
        let base_view =
            View::new(base_rev.clone(), vec![(b"main".to_vec(), base_rev.clone())]).unwrap();
        record(
            repo,
            idx,
            device,
            op_type::SNAPSHOT,
            &base_view,
            std::slice::from_ref(&base_rev),
            None,
        )
        .unwrap();

        let agent = agent_signer(repo, device, run_a, b"local:diff-bot");
        record(repo, idx, &agent, op_type::RUN_START, &base_view, &[], None).unwrap();

        // After-run tree: modified text, added text, deleted text, binary change,
        // executable mode change, added symlink, and conflict entry.
        let after_src = Tree::new(vec![
            TreeEntry {
                name: b"app.rs".to_vec(),
                kind: EntryKind::File,
                target: put_blob(
                    b"fn main() {\n    println!(\"v2\");\n    println!(\"extra\");\n}\n",
                ),
            },
            TreeEntry {
                name: b"new.rs".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"pub fn added() {}\n"),
            },
        ])
        .unwrap();
        let after_src_id = repo.store().put(&after_src.encode().unwrap()).unwrap();

        let conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            base: ConflictSide::absent(),
            current: ConflictSide::entry(EntryKind::File, put_blob(b"cur\n")),
            other: ConflictSide::entry(EntryKind::File, put_blob(b"oth\n")),
        };
        let conflict_id = repo.store().put(&conflict.encode().unwrap()).unwrap();

        let after_tree = Tree::new(vec![
            TreeEntry {
                name: b"bin.dat".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"\x00\x01\x02after"),
            },
            TreeEntry {
                name: b"conflicted.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: conflict_id,
            },
            TreeEntry {
                name: b"link.txt".to_vec(),
                kind: EntryKind::Symlink,
                target: put_blob(b"src/app.rs"),
            },
            TreeEntry {
                name: b"script.sh".to_vec(),
                kind: EntryKind::Executable,
                target: put_blob(b"#!/bin/sh\necho hi\n"),
            },
            TreeEntry {
                name: b"src".to_vec(),
                kind: EntryKind::Directory,
                target: after_src_id,
            },
        ])
        .unwrap();
        let after_tree_id = repo.store().put(&after_tree.encode().unwrap()).unwrap();
        let after_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![base_rev],
            predecessors: vec![],
            tree: after_tree_id,
            description: b"agent work".to_vec(),
            time: SystemClock.now(),
        };
        let after_rev = repo.store().put(&after_change.encode().unwrap()).unwrap();
        let after_view = View::new(
            after_rev.clone(),
            vec![(b"main".to_vec(), after_rev.clone())],
        )
        .unwrap();
        record(
            repo,
            idx,
            &agent,
            op_type::SNAPSHOT,
            &after_view,
            &[after_rev],
            None,
        )
        .unwrap();
        record(repo, idx, &agent, op_type::RUN_END, &after_view, &[], None).unwrap();

        // Second run sharing prefix c1 for ambiguity tests.
        let agent_b = agent_signer(repo, device, run_b, b"local:other");
        record(
            repo,
            idx,
            &agent_b,
            op_type::RUN_START,
            &after_view,
            &[],
            None,
        )
        .unwrap();
        record(
            repo,
            idx,
            &agent_b,
            op_type::RUN_END,
            &after_view,
            &[],
            None,
        )
        .unwrap();
    });

    let oplog_path = ord.work().join(".ord/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // 1. `ord agent diff c101 --stat`
    let stat = ord.run_in_process(["agent", "diff", "c101", "--stat"]);
    assert_eq!(
        stat.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&stat.stderr)
    );
    let stat_text = String::from_utf8(stat.stdout).unwrap();
    assert!(
        stat_text.contains("M bin.dat         [binary]"),
        "{stat_text}"
    );
    assert!(
        stat_text.contains("A conflicted.txt  [conflict]"),
        "{stat_text}"
    );
    assert!(
        stat_text.contains("A link.txt        [symlink]"),
        "{stat_text}"
    );
    assert!(
        stat_text.contains("D old.txt         +0 -1 -"),
        "{stat_text}"
    );
    assert!(
        stat_text.contains("M script.sh       +0 -0 [mode 100644 -> 100755]"),
        "{stat_text}"
    );
    assert!(
        stat_text.contains("M src/app.rs      +2 -1 ++-"),
        "{stat_text}"
    );
    assert!(
        stat_text.contains("A src/new.rs      +1 -0 +"),
        "{stat_text}"
    );
    assert!(
        stat_text.contains("7 files changed, 3 insertions(+), 2 deletions(-)"),
        "{stat_text}"
    );

    // 2. `ord agent diff c101` (full unified diff + non-text markers)
    let diff = ord.run_in_process(["agent", "diff", "c101"]);
    assert_eq!(
        diff.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let diff_text = String::from_utf8(diff.stdout).unwrap();
    assert!(
        diff_text.contains("Binary files a/bin.dat and b/bin.dat differ"),
        "{diff_text}"
    );
    assert!(
        diff_text.contains("conflict entry: absent -> conflict"),
        "{diff_text}"
    );
    assert!(
        diff_text.contains("symlink added: -> src/app.rs"),
        "{diff_text}"
    );
    assert!(
        diff_text.contains("old mode 100644\nnew mode 100755"),
        "{diff_text}"
    );
    assert!(
        diff_text.contains("--- a/src/app.rs\n+++ b/src/app.rs\n"),
        "{diff_text}"
    );
    assert!(
        diff_text.contains(
            "-    println!(\"v1\");\n+    println!(\"v2\");\n+    println!(\"extra\");\n"
        ),
        "{diff_text}"
    );
    assert!(
        diff_text
            .contains("--- /dev/null\n+++ b/src/new.rs\n@@ -0,0 +1,1 @@\n+pub fn added() {}\n"),
        "{diff_text}"
    );

    // 3. Path-filtered `ord agent diff c101 src/app.rs` and directory prefix `src`
    let single = ord.run_in_process(["agent", "diff", "c101", "src/app.rs"]);
    assert_eq!(single.status.code(), Some(0));
    let single_text = String::from_utf8(single.stdout).unwrap();
    assert!(single_text.contains("src/app.rs"), "{single_text}");
    assert!(!single_text.contains("src/new.rs"), "{single_text}");
    assert!(!single_text.contains("bin.dat"), "{single_text}");

    let dir_json = ord.run_in_process(["agent", "diff", "c101", "--stat", "--json", "src"]);
    assert_eq!(
        dir_json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dir_json.stderr)
    );
    let dir_json_text = String::from_utf8(dir_json.stdout).unwrap();
    assert!(
        dir_json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent diff\",\"ok\":true,\"data\":{"
        ),
        "{dir_json_text}"
    );
    assert!(
        dir_json_text.contains("\"path\":\"src/app.rs\""),
        "{dir_json_text}"
    );
    assert!(
        dir_json_text.contains("\"path\":\"src/new.rs\""),
        "{dir_json_text}"
    );
    assert!(!dir_json_text.contains("bin.dat"), "{dir_json_text}");
    assert!(
        dir_json_text.contains("\"summary\":{\"files\":2,\"insertions\":3,\"deletions\":1}"),
        "{dir_json_text}"
    );

    // Untouched path returns a clear error (human + JSON).
    let missing = ord.run_in_process(["agent", "diff", "c101", "untouched.rs", "--json"]);
    assert_eq!(missing.status.code(), Some(1));
    let missing_err = String::from_utf8(missing.stderr).unwrap();
    assert!(
        missing_err.contains("\"command\":\"agent diff\"")
            && missing_err.contains("\"kind\":\"path_not_changed_by_run\""),
        "{missing_err}"
    );

    // 4. `ord agent show c101 --stat --patch` (human + JSON)
    let show = ord.run_in_process(["agent", "show", "c101", "--stat", "--patch"]);
    assert_eq!(
        show.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&show.stderr)
    );
    let show_text = String::from_utf8(show.stdout).unwrap();
    assert!(
        show_text.contains("workload:   local:diff-bot"),
        "{show_text}"
    );
    assert!(
        show_text.contains("  M src/app.rs      +2 -1 ++-"),
        "{show_text}"
    );
    assert!(
        show_text.contains("diff --ord a/src/app.rs b/src/app.rs"),
        "{show_text}"
    );

    let show_json = ord.run_in_process(["agent", "show", "c101", "--stat", "--patch", "--json"]);
    assert_eq!(show_json.status.code(), Some(0));
    let show_json_text = String::from_utf8(show_json.stdout).unwrap();
    assert!(
        show_json_text.contains("\"command\":\"agent show\""),
        "{show_json_text}"
    );
    assert!(show_json_text.contains("\"files\":["), "{show_json_text}");
    assert!(
        show_json_text.contains("\"patch\":\"diff --ord"),
        "{show_json_text}"
    );
    assert!(
        show_json_text.contains("\"summary\":{\"files\":7,\"insertions\":3,\"deletions\":2}"),
        "{show_json_text}"
    );

    // 5. `run:<prefix>` revset works across `ord log` and `ord file` commands.
    let log_out = ord.run_in_process(["log", "-r", "run:c101"]);
    assert_eq!(
        log_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&log_out.stderr)
    );
    let log_text = String::from_utf8(log_out.stdout).unwrap();
    assert!(log_text.contains("agent work"), "{log_text}");

    let file_list = ord.run_in_process(["file", "list", "-r", "run:c101"]);
    assert_eq!(
        file_list.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&file_list.stderr)
    );
    let list_text = String::from_utf8(file_list.stdout).unwrap();
    assert!(list_text.contains("src/new.rs"), "{list_text}");
    assert!(!list_text.contains("old.txt"), "{list_text}");

    let file_before = ord.run_in_process(["file", "show", "-r", "run:c101:before", "old.txt"]);
    assert_eq!(
        file_before.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&file_before.stderr)
    );
    assert_eq!(
        String::from_utf8(file_before.stdout).unwrap(),
        "remove me\n"
    );

    let unknown_run = ord.run_in_process(["log", "-r", "run:deadbeef"]);
    assert_eq!(unknown_run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown_run.stderr).contains("unknown agent run deadbeef"));

    let amb_run = ord.run_in_process(["file", "list", "-r", "run:c1"]);
    assert_eq!(amb_run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&amb_run.stderr).contains("ambiguous agent run prefix"));

    // Read-only guarantee: .ord/oplog was never modified.
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
}

#[test]
fn agent_close_records_zero_revision_run_closed_and_passes_verify() {
    let ord = OrdHarness::shared("agent-close-zero-rev");
    init_repo(&ord);

    let dead_run = [0xaa; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let a = agent_signer(repo, device, dead_run, b"local:crashed-bot");
        let v = current_view(repo, idx);
        record(repo, idx, &a, op_type::RUN_START, &v, &[], None).unwrap();
        drop(create_active_file(&ord, &dead_run, false));
    });

    // Uncommitted human edit made after the wrapper died.
    fs::write(ord.work().join("human-later.txt"), b"human edit\n").unwrap();

    let close = ord.run_in_process(["agent", "close", "aaaaaaaa"]);
    assert_eq!(
        close.status.code(),
        Some(0),
        "agent close failed: {}",
        String::from_utf8_lossy(&close.stderr)
    );
    let stdout = String::from_utf8(close.stdout).unwrap();
    assert!(stdout.contains("closed agent run aaaaaaaa"), "{stdout}");
    assert!(!stdout.contains("snapshot"), "{stdout}");

    // Verify zero-revision RUN_CLOSED was recorded under the device key.
    {
        let repo =
            pqvcs_cli::repo::Repo::open(&ord.work(), pqvcs_cli::repo::LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let last = idx.ops().last().unwrap();
        assert_eq!(last.op_type, op_type::RUN_CLOSED);
        assert!(last.run.is_none(), "RUN_CLOSED must be Device-signed");
        assert!(
            last.created.is_empty(),
            "default ord agent close must record zero created revisions"
        );
    }

    // Run is now closed with no attributed file changes.
    let show = ord.run_in_process(["agent", "show", "aaaaaaaa", "--json"]);
    assert_eq!(show.status.code(), Some(0));
    let show_json = String::from_utf8(show.stdout).unwrap();
    assert!(show_json.contains("\"status\":\"closed\""), "{show_json}");
    assert!(show_json.contains("\"changed_paths\":[]"), "{show_json}");

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );

    // Later human edit remains on disk untouched.
    assert_eq!(
        fs::read_to_string(ord.work().join("human-later.txt")).unwrap(),
        "human edit\n"
    );
}

#[test]
fn agent_close_snapshot_attributes_working_copy_to_run_closed() {
    let ord = OrdHarness::shared("agent-close-snapshot");
    init_repo(&ord);

    let dead_run = [0xbb; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let a = agent_signer(repo, device, dead_run, b"local:crashed-snap");
        let v = current_view(repo, idx);
        record(repo, idx, &a, op_type::RUN_START, &v, &[], None).unwrap();
        drop(create_active_file(&ord, &dead_run, false));
    });

    fs::write(ord.work().join("dead-agent-edit.txt"), b"agent work\n").unwrap();

    let close = ord.run_in_process(["agent", "close", "bbbbbbbb", "--snapshot"]);
    assert_eq!(
        close.status.code(),
        Some(0),
        "agent close --snapshot failed: {}",
        String::from_utf8_lossy(&close.stderr)
    );
    let stdout = String::from_utf8(close.stdout).unwrap();
    assert!(
        stdout.contains("closed agent run bbbbbbbb") && stdout.contains("snapshot"),
        "{stdout}"
    );

    {
        let repo =
            pqvcs_cli::repo::Repo::open(&ord.work(), pqvcs_cli::repo::LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let last = idx.ops().last().unwrap();
        assert_eq!(last.op_type, op_type::RUN_CLOSED);
        assert!(last.run.is_none(), "RUN_CLOSED must be Device-signed");
        assert_eq!(
            last.created.len(),
            1,
            "ord agent close --snapshot must record a created revision"
        );
    }

    let show = ord.run_in_process(["agent", "show", "bbbbbbbb", "--json"]);
    assert_eq!(show.status.code(), Some(0));
    let show_json = String::from_utf8(show.stdout).unwrap();
    assert!(show_json.contains("\"status\":\"closed\""), "{show_json}");
    assert!(
        show_json.contains("\"dead-agent-edit.txt\""),
        "expected dead-agent-edit.txt attributed to run: {show_json}"
    );

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn agent_close_all_skips_active_and_refuses_active_or_closed_prefix() {
    let ord = OrdHarness::shared("agent-close-all");
    init_repo(&ord);

    let dead1 = [0xd1; 16];
    let dead2 = [0xd2; 16];
    let active = [0xd3; 16];
    let ended = [0xd4; 16];

    with_write_repo(&ord, |repo, idx, device| {
        for (run, name) in [(dead1, b"local:d1".as_slice()), (dead2, b"local:d2")] {
            let a = agent_signer(repo, device, run, name);
            let v = current_view(repo, idx);
            record(repo, idx, &a, op_type::RUN_START, &v, &[], None).unwrap();
            drop(create_active_file(&ord, &run, false));
        }

        let a_active = agent_signer(repo, device, active, b"local:active");
        let v = current_view(repo, idx);
        record(repo, idx, &a_active, op_type::RUN_START, &v, &[], None).unwrap();

        let a_ended = agent_signer(repo, device, ended, b"local:ended");
        let v = current_view(repo, idx);
        record(repo, idx, &a_ended, op_type::RUN_START, &v, &[], None).unwrap();
        let v = current_view(repo, idx);
        record(repo, idx, &a_ended, op_type::RUN_END, &v, &[], None).unwrap();
    });

    let _active_lock = create_active_file(&ord, &active, true);

    // Refuses active run by prefix.
    let err_active = ord.run_in_process(["agent", "close", "d3d3d3d3"]);
    assert_eq!(err_active.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&err_active.stderr).contains("still active"),
        "{}",
        String::from_utf8_lossy(&err_active.stderr)
    );

    // Refuses already-ended run by prefix.
    let err_ended = ord.run_in_process(["agent", "close", "d4d4d4d4"]);
    assert_eq!(err_ended.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&err_ended.stderr).contains("already closed"),
        "{}",
        String::from_utf8_lossy(&err_ended.stderr)
    );

    // Closes both dead runs with --all --json while leaving the active run open.
    let close_all = ord.run_in_process(["agent", "close", "--all", "--json"]);
    assert_eq!(
        close_all.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&close_all.stderr)
    );
    let json_text = String::from_utf8(close_all.stdout).unwrap();
    assert!(
        json_text.contains("\"command\":\"agent close\""),
        "{json_text}"
    );
    assert!(json_text.contains("d1d1d1d1"), "{json_text}");
    assert!(json_text.contains("d2d2d2d2"), "{json_text}");
    assert!(!json_text.contains("d3d3d3d3"), "{json_text}");
    assert!(json_text.contains("\"snapshot\":false"), "{json_text}");

    // Second --all finds no dead runs.
    let close_again = ord.run_in_process(["agent", "close", "--all"]);
    assert_eq!(close_again.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&close_again.stdout).contains("no dead agent runs"),
        "{}",
        String::from_utf8_lossy(&close_again.stdout)
    );

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[cfg(unix)]
#[test]
fn agent_metadata_records_label_command_exit_status_and_failed_filter() {
    let ord = OrdHarness::shared("agent-metadata-e2e");
    init_repo(&ord);

    // 1. Successful labeled run (exit 0).
    let ok_run = ord.run([
        "agent",
        "--name",
        "ok-bot",
        "-m",
        "Fix tests",
        "--",
        "sh",
        "-c",
        "exit 0",
    ]);
    assert_eq!(
        ok_run.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok_run.stderr)
    );

    // 2. Failing labeled run (exit 7) — exact child exit code preserved.
    let fail_run = ord.run([
        "agent",
        "--name",
        "fail-bot",
        "--message",
        "Broken build",
        "--",
        "sh",
        "-c",
        "exit 7",
    ]);
    assert_eq!(
        fail_run.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&fail_run.stderr)
    );

    // 3. Unlabeled run (exit 0) — falls back to command summary in list.
    let unlabeled_run = ord.run(["agent", "--name", "plain-bot", "--", "sh", "-c", "exit 0"]);
    assert_eq!(
        unlabeled_run.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&unlabeled_run.stderr)
    );

    // Verify metadata files exist and never store ORD_AGENT_KEY.
    let runs_dir = ord.work().join(".ord/runs");
    let mut meta_count = 0usize;
    for entry in fs::read_dir(&runs_dir).unwrap() {
        let meta_path = entry.unwrap().path().join("metadata");
        assert!(meta_path.is_file(), "missing metadata at {meta_path:?}");
        let raw = fs::read(&meta_path).unwrap();
        assert!(!raw.windows(13).any(|w| w == b"ORD_AGENT_KEY"));
        meta_count += 1;
    }
    assert_eq!(meta_count, 3);

    // Human `agent list`: header row + newest first, failed(7) badge, label, and fallback command.
    let list = ord.run_in_process(["agent", "list"]);
    assert_eq!(list.status.code(), Some(0));
    let list_text = String::from_utf8(list.stdout).unwrap();
    let lines: Vec<&str> = list_text.lines().collect();
    assert_eq!(lines.len(), 4, "{list_text}");
    assert!(
        lines[0].starts_with("RUN") && lines[0].contains("SUMMARY"),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].contains("ended")
            && lines[1].contains("local:plain-bot")
            && lines[1].contains("sh -c 'exit 0'"),
        "{}",
        lines[1]
    );
    assert!(
        lines[2].contains("failed(7)")
            && lines[2].contains("local:fail-bot")
            && lines[2].contains("Broken build"),
        "{}",
        lines[2]
    );
    assert!(
        lines[3].contains("ended")
            && lines[3].contains("local:ok-bot")
            && lines[3].contains("Fix tests"),
        "{}",
        lines[3]
    );

    // Colored `agent list`: bold header row, and failed(7) must be bold red (\x1b[1;31m), NOT bold green (\x1b[1;32m).
    let colored = ord.run_in_process(["--color", "always", "agent", "list"]);
    assert_eq!(colored.status.code(), Some(0));
    let colored_text = String::from_utf8(colored.stdout).unwrap();
    let colored_lines: Vec<&str> = colored_text.lines().collect();
    assert!(
        colored_lines[0].starts_with("\x1b[1mRUN") && colored_lines[0].contains("SUMMARY"),
        "expected bold header row: {:?}",
        colored_lines[0]
    );
    assert!(
        colored_lines[2].contains("\x1b[1;31mfailed(7)"),
        "expected red badge for failed run: {:?}",
        colored_lines[2]
    );
    assert!(
        !colored_lines[2].contains("\x1b[1;32mfailed(7)"),
        "failed run must not be green: {:?}",
        colored_lines[2]
    );
    assert!(
        colored_lines[3].contains("\x1b[1;32mended"),
        "expected green badge for zero-exit run: {:?}",
        colored_lines[3]
    );

    // `--failed` filter isolates only the non-zero exit run.
    let failed_only = ord.run_in_process(["agent", "list", "--failed"]);
    assert_eq!(failed_only.status.code(), Some(0));
    let failed_text = String::from_utf8(failed_only.stdout).unwrap();
    let failed_lines: Vec<&str> = failed_text.lines().collect();
    assert_eq!(failed_lines.len(), 2, "{failed_text}");
    assert!(failed_lines[0].starts_with("RUN"), "{}", failed_lines[0]);
    assert!(
        failed_lines[1].contains("failed(7)") && failed_lines[1].contains("Broken build"),
        "{}",
        failed_lines[1]
    );

    // Extract run prefixes for `agent show`.
    let fail_prefix = failed_lines[1].split_whitespace().next().unwrap();
    let ok_prefix = lines[3].split_whitespace().next().unwrap();
    let plain_prefix = lines[1].split_whitespace().next().unwrap();

    // `agent show` on failed run (human + JSON).
    let show_fail = ord.run_in_process(["agent", "show", fail_prefix]);
    assert_eq!(show_fail.status.code(), Some(0));
    let show_fail_text = String::from_utf8(show_fail.stdout).unwrap();
    assert!(
        show_fail_text.contains("status:     failed(7)\n"),
        "{show_fail_text}"
    );
    assert!(
        show_fail_text.contains("message:    Broken build\n"),
        "{show_fail_text}"
    );
    assert!(
        show_fail_text.contains("command:    sh -c 'exit 7'\n"),
        "{show_fail_text}"
    );
    assert!(
        show_fail_text.contains("exit_code:  7\n"),
        "{show_fail_text}"
    );

    let show_fail_json = ord.run_in_process(["agent", "show", fail_prefix, "--json"]);
    assert_eq!(show_fail_json.status.code(), Some(0));
    assert!(show_fail_json.stderr.is_empty());
    let show_fail_json_text = String::from_utf8(show_fail_json.stdout).unwrap();
    for needle in [
        "\"description\":\"Broken build\"",
        "\"command\":[\"sh\",\"-c\",\"exit 7\"]",
        "\"exit_code\":7",
    ] {
        assert!(
            show_fail_json_text.contains(needle),
            "missing {needle}: {show_fail_json_text}"
        );
    }

    // `agent show` on unlabeled run omits `message:` line and emits `"description":null` in JSON.
    let show_plain = ord.run_in_process(["agent", "show", plain_prefix]);
    assert_eq!(show_plain.status.code(), Some(0));
    let show_plain_text = String::from_utf8(show_plain.stdout).unwrap();
    assert!(!show_plain_text.contains("message:"), "{show_plain_text}");
    assert!(
        show_plain_text.contains("command:    sh -c 'exit 0'\n"),
        "{show_plain_text}"
    );
    assert!(
        show_plain_text.contains("exit_code:  0\n"),
        "{show_plain_text}"
    );

    let show_plain_json = ord.run_in_process(["agent", "show", plain_prefix, "--json"]);
    assert_eq!(show_plain_json.status.code(), Some(0));
    let show_plain_json_text = String::from_utf8(show_plain_json.stdout).unwrap();
    assert!(
        show_plain_json_text.contains("\"description\":null"),
        "{show_plain_json_text}"
    );
    assert!(
        show_plain_json_text.contains("\"exit_code\":0"),
        "{show_plain_json_text}"
    );

    // `agent list --json` and `agent list --failed --json`.
    let list_json = ord.run_in_process(["agent", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0));
    let list_json_text = String::from_utf8(list_json.stdout).unwrap();
    for needle in [
        "\"description\":\"Fix tests\"",
        "\"description\":\"Broken build\"",
        "\"description\":null",
        "\"exit_code\":0",
        "\"exit_code\":7",
    ] {
        assert!(
            list_json_text.contains(needle),
            "missing {needle}: {list_json_text}"
        );
    }

    let failed_json = ord.run_in_process(["agent", "list", "--failed", "--json"]);
    assert_eq!(failed_json.status.code(), Some(0));
    let failed_json_text = String::from_utf8(failed_json.stdout).unwrap();
    assert!(failed_json_text.contains("\"exit_code\":7"));
    assert!(!failed_json_text.contains("\"exit_code\":0"));
    assert!(!failed_json_text.contains(ok_prefix));

    // `ord verify` must pass cleanly.
    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[cfg(unix)]
#[test]
fn agent_metadata_records_signal_termination_and_escapes_control_chars() {
    let ord = OrdHarness::shared("agent-metadata-signal");
    init_repo(&ord);

    let out = ord.run([
        "agent",
        "--name",
        "sig-bot",
        "-m",
        "Bad\x1b[31m\nlabel",
        "--",
        "sh",
        "-c",
        "kill -9 $$",
    ]);
    // Requirement 13.8: signal termination exits the wrapper with status 1.
    assert_eq!(out.status.code(), Some(1));

    let list = ord.run_in_process(["agent", "list"]);
    assert_eq!(list.status.code(), Some(0));
    let list_text = String::from_utf8(list.stdout).unwrap();
    assert!(!list_text.contains('\x1b'), "{list_text}");
    assert!(list_text.contains("failed(137)"), "{list_text}");
    assert!(list_text.contains(r"Bad\x1b[31m\x0alabel"), "{list_text}");

    let prefix = list_text
        .lines()
        .nth(1)
        .and_then(|line| line.split_whitespace().next())
        .unwrap();
    let show = ord.run_in_process(["agent", "show", prefix]);
    assert_eq!(show.status.code(), Some(0));
    let show_text = String::from_utf8(show.stdout).unwrap();
    assert!(!show_text.contains('\x1b'), "{show_text}");
    assert!(
        show_text.contains("status:     failed(137)\n"),
        "{show_text}"
    );
    assert!(
        show_text.contains("message:    Bad\\x1b[31m\\x0alabel\n"),
        "{show_text}"
    );
    assert!(show_text.contains("exit_code:  137\n"), "{show_text}");

    let show_json = ord.run_in_process(["agent", "show", prefix, "--json"]);
    assert_eq!(show_json.status.code(), Some(0));
    let show_json_text = String::from_utf8(show_json.stdout).unwrap();
    assert!(
        show_json_text.contains("\"exit_code\":137"),
        "{show_json_text}"
    );

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn agent_metadata_handles_historical_missing_and_malformed_files() {
    let ord = OrdHarness::shared("agent-metadata-missing-malformed");
    init_repo(&ord);

    let historical_run = [0xe1; 16];
    let malformed_run = [0xe2; 16];
    let oversized_run = [0xe3; 16];

    with_write_repo(&ord, |repo, idx, device| {
        for (run, workload) in [
            (historical_run, &b"local:old-bot"[..]),
            (malformed_run, &b"local:bad-meta"[..]),
            (oversized_run, &b"local:big-meta"[..]),
        ] {
            let agent = agent_signer(repo, device, run, workload);
            let v = current_view(repo, idx);
            record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
            record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
        }
    });

    // Write corrupt and oversized metadata files for e2 and e3; leave e1 without metadata.
    fs::write(
        ord.work()
            .join(".ord/runs")
            .join(hex::encode(malformed_run))
            .join("metadata"),
        b"not-valid-metadata",
    )
    .unwrap();
    fs::write(
        ord.work()
            .join(".ord/runs")
            .join(hex::encode(oversized_run))
            .join("metadata"),
        vec![b'z'; 70_000],
    )
    .unwrap();

    // `agent list` and `agent list --json` succeed cleanly.
    let list = ord.run_in_process(["agent", "list"]);
    assert_eq!(list.status.code(), Some(0));
    assert!(list.stderr.is_empty());
    let list_text = String::from_utf8(list.stdout).unwrap();
    assert_eq!(list_text.lines().count(), 4, "{list_text}");

    let list_json = ord.run_in_process(["agent", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0));
    assert!(list_json.stderr.is_empty());
    let list_json_text = String::from_utf8(list_json.stdout).unwrap();
    assert_eq!(
        list_json_text
            .matches("\"description\":null,\"command\":null,\"exit_code\":null")
            .count(),
        3,
        "{list_json_text}"
    );

    // `agent show` on each omits missing metadata lines and emits nulls in JSON.
    for prefix in ["e1e1e1e1", "e2e2e2e2", "e3e3e3e3"] {
        let show = ord.run_in_process(["agent", "show", prefix]);
        assert_eq!(show.status.code(), Some(0));
        assert!(show.stderr.is_empty());
        let text = String::from_utf8(show.stdout).unwrap();
        assert!(!text.contains("message:"), "{prefix}: {text}");
        assert!(!text.contains("command:"), "{prefix}: {text}");
        assert!(!text.contains("exit_code:"), "{prefix}: {text}");

        let show_json = ord.run_in_process(["agent", "show", prefix, "--json"]);
        assert_eq!(show_json.status.code(), Some(0));
        assert!(show_json.stderr.is_empty());
        let json_text = String::from_utf8(show_json.stdout).unwrap();
        assert!(
            json_text.contains("\"description\":null,\"command\":null,\"exit_code\":null"),
            "{prefix}: {json_text}"
        );
    }
}

#[test]
fn agent_metadata_rejects_empty_and_oversized_message() {
    let ord = OrdHarness::shared("agent-message-validation");
    init_repo(&ord);

    let empty = ord.run(["agent", "-m", "", "--", "true"]);
    assert_eq!(empty.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&empty.stderr).contains("--message"),
        "{}",
        String::from_utf8_lossy(&empty.stderr)
    );

    let too_long = "a".repeat(4_097);
    let oversized = ord.run(["agent", "--message", &too_long, "--", "true"]);
    assert_eq!(oversized.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&oversized.stderr).contains("--message"),
        "{}",
        String::from_utf8_lossy(&oversized.stderr)
    );
}
