//! End-to-end integration tests for native `ord bisect`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
#[cfg(unix)]
use pqvcs_cli::wc::scan;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

#[cfg(unix)]
use pqvcs_cli_test_support::agent_signer as build_agent_signer;
use pqvcs_cli_test_support::git::colocated_repo;
use pqvcs_cli_test_support::{current_view, key_store, stderr, stdout, OrdHarness};

/// Recursively snapshots all file contents under `dir` (or a single file) so we
/// can assert byte-for-byte equality of `.ord/oplog` and `.ord/objects`.
fn snapshot_tree_bytes(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let meta = fs::metadata(cur).unwrap();
        if meta.is_file() {
            let rel = cur
                .strip_prefix(base)
                .unwrap_or(cur)
                .to_string_lossy()
                .into_owned();
            out.insert(rel, fs::read(cur).unwrap());
        } else if meta.is_dir() {
            let mut entries: Vec<_> = fs::read_dir(cur).unwrap().map(|e| e.unwrap()).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                walk(base, &entry.path(), out);
            }
        }
    }
    if path.exists() {
        walk(path, path, &mut out);
    }
    out
}

/// Returns the parent revision of the current working-copy change (i.e. the
/// most recently saved revision).
fn last_saved_rev(ord: &OrdHarness) -> String {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view = current_view(&repo, &idx);
    let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    wc.parents[0].render()
}

#[cfg(unix)]
fn record_agent_save(
    ord: &OrdHarness,
    run: [u8; 16],
    workload: &[u8],
    file_name: &str,
    content: &[u8],
    message: &[u8],
) -> String {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(ord);
    let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let agent = build_agent_signer(&repo, &device, run, workload, true);

    let view = current_view(&repo, &idx);
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();

    fs::write(ord.work().join(file_name), content).unwrap();
    scan::snapshot(&repo, &mut idx, &agent).unwrap();

    let view = current_view(&repo, &idx);
    let mut wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    wc.description = message.to_vec();
    let saved_rev = repo.store().put(&wc.encode().unwrap()).unwrap();
    let next_wc = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![saved_rev.clone()],
        predecessors: vec![],
        tree: wc.tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let next_rev = repo.store().put(&next_wc.encode().unwrap()).unwrap();
    let next_view = View::new(next_rev.clone(), view.branches().to_vec()).unwrap();
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::SAVE,
        &next_view,
        &[saved_rev.clone(), next_rev],
        None,
    )
    .unwrap();

    let view = current_view(&repo, &idx);
    record(&repo, &mut idx, &agent, op_type::RUN_END, &view, &[], None).unwrap();
    saved_rev.render()
}

#[test]
fn bisect_linear_interactive_isolates_culprit_with_zero_oplog_or_object_changes() {
    let ord = OrdHarness::new("bisect-linear");
    let _ = key_store(&ord);
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    let mut saved_revs = Vec::new();
    for i in 1..=6 {
        let body = if i >= 4 {
            format!("step {i}: BROKEN\n")
        } else {
            format!("step {i}: ok\n")
        };
        fs::write(ord.work().join("app.txt"), body).unwrap();
        let save = ord.run(["save", "-m", &format!("commit {i}")]);
        assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
        saved_revs.push(last_saved_rev(&ord));
    }

    let original_app = fs::read_to_string(ord.work().join("app.txt")).unwrap();
    let oplog_before = snapshot_tree_bytes(&ord.work().join(".ord/oplog"));
    let objects_before = snapshot_tree_bytes(&ord.work().join(".ord/objects"));

    let start = ord.run(["bisect", "start", "--bad", "@", "--good", &saved_revs[0]]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));
    assert!(ord.work().join(".ord/bisect-state.json").exists());

    // Step interactively until isolated.
    let mut final_output = stdout(&start);
    let mut steps = 0usize;
    while !final_output.contains("first bad revision:") {
        steps += 1;
        assert!(steps <= 6, "too many bisect steps: {final_output}");
        let content = fs::read_to_string(ord.work().join("app.txt")).unwrap();
        let verdict = if content.contains("BROKEN") {
            "bad"
        } else {
            "good"
        };
        let step_out = ord.run(["bisect", verdict]);
        assert_eq!(step_out.status.code(), Some(0), "{}", stderr(&step_out));
        final_output = stdout(&step_out);
    }

    // Commit 4 (index 3) is the culprit.
    assert!(
        final_output.contains(&saved_revs[3]),
        "expected culprit {} in output:\n{final_output}",
        saved_revs[3]
    );
    assert!(
        final_output.contains("description: commit 4"),
        "{final_output}"
    );
    assert!(final_output.contains("verified: yes"), "{final_output}");

    // Reset restores original working copy and deletes bisect-state.json.
    let reset = ord.run(["bisect", "reset"]);
    assert_eq!(reset.status.code(), Some(0), "{}", stderr(&reset));
    assert!(!ord.work().join(".ord/bisect-state.json").exists());
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        original_app
    );

    // Zero changes in .ord/oplog and .ord/objects across the full cycle.
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/oplog")),
        oplog_before
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/objects")),
        objects_before
    );
}

#[test]
fn bisect_merge_dag_isolates_culprit() {
    let ord = OrdHarness::new("bisect-merge");
    let _ = key_store(&ord);
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    // Base commit.
    fs::write(ord.work().join("base.txt"), "ok\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "base"]).status.code(), Some(0));
    let base_rev = last_saved_rev(&ord);

    // Branch A (clean).
    fs::write(ord.work().join("a.txt"), "a1\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "a1"]).status.code(), Some(0));
    let a1_rev = last_saved_rev(&ord);

    // Create divergent branch B directly in the store and merge it with `ord merge`.
    let (b1_rev, b2_rev) = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let keys = key_store(&ord);
        let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
        let base_oid = pqvcs_kernel::hash::ObjectId::parse(&base_rev).unwrap();
        let base_change = Change::decode(&repo.store().get(&base_oid).unwrap()).unwrap();

        // Build tree with base.txt + broken.txt for b1.
        let mut flat = std::collections::BTreeMap::new();
        let base_tree =
            pqvcs_kernel::history::Tree::decode(&repo.store().get(&base_change.tree).unwrap())
                .unwrap();
        pqvcs_cli::wc::tree::flatten(
            repo.store(),
            &base_tree,
            &mut flat,
            None,
            pqvcs_cli::wc::tree::EmptyDirs::Keep,
        )
        .unwrap();
        let broken_blob = pqvcs_kernel::chunk::store_file(
            repo.store(),
            repo.config().hash,
            b"BROKEN\n",
            &pqvcs_kernel::chunk::ChunkerParams::default(),
        )
        .unwrap();
        flat.insert(
            b"broken.txt".to_vec(),
            pqvcs_cli::wc::state::Entry {
                kind: pqvcs_kernel::history::EntryKind::File,
                target: broken_blob,
            },
        );
        let b1_tree = pqvcs_cli::wc::tree::build_tree(repo.store(), &flat).unwrap();
        let b1_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![base_oid],
            predecessors: vec![],
            tree: b1_tree.clone(),
            description: b"branch b1 breaks".to_vec(),
            time: SystemClock.now(),
        };
        let b1_oid = repo.store().put(&b1_change.encode().unwrap()).unwrap();

        let extra_blob = pqvcs_kernel::chunk::store_file(
            repo.store(),
            repo.config().hash,
            b"more\n",
            &pqvcs_kernel::chunk::ChunkerParams::default(),
        )
        .unwrap();
        flat.insert(
            b"b2.txt".to_vec(),
            pqvcs_cli::wc::state::Entry {
                kind: pqvcs_kernel::history::EntryKind::File,
                target: extra_blob,
            },
        );
        let b2_tree = pqvcs_cli::wc::tree::build_tree(repo.store(), &flat).unwrap();
        let b2_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![b1_oid.clone()],
            predecessors: vec![],
            tree: b2_tree,
            description: b"branch b2".to_vec(),
            time: SystemClock.now(),
        };
        let b2_oid = repo.store().put(&b2_change.encode().unwrap()).unwrap();

        let view = current_view(&repo, &idx);
        let mut branches = view.branches().to_vec();
        branches.push((b"topic".to_vec(), b2_oid.clone()));
        let next_view = View::new(view.working_copy.clone(), branches).unwrap();
        record(
            &repo,
            &mut idx,
            &device,
            op_type::SAVE,
            &next_view,
            &[b1_oid.clone(), b2_oid.clone()],
            None,
        )
        .unwrap();
        (b1_oid.render(), b2_oid.render())
    };
    let _ = (a1_rev, b2_rev);

    let merge = ord.run(["merge", "topic", "-m", "merge topic"]);
    assert_eq!(merge.status.code(), Some(0), "{}", stderr(&merge));

    let start = ord.run(["bisect", "start", "--bad", "@", "--good", &base_rev]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));

    let mut out = stdout(&start);
    let mut steps = 0usize;
    while !out.contains("first bad revision:") {
        steps += 1;
        assert!(steps <= 6, "too many merge bisect steps: {out}");
        let verdict = if ord.work().join("broken.txt").exists() {
            "bad"
        } else {
            "good"
        };
        let res = ord.run(["bisect", verdict]);
        assert_eq!(res.status.code(), Some(0), "{}", stderr(&res));
        out = stdout(&res);
    }

    assert!(out.contains(&b1_rev), "expected b1 {b1_rev}, got:\n{out}");
    assert!(out.contains("branch b1 breaks"), "{out}");
    assert_eq!(ord.run(["bisect", "reset"]).status.code(), Some(0));
}

#[cfg(unix)]
#[test]
fn bisect_run_automated_handles_good_bad_skip_abort_and_isolated() {
    let ord = OrdHarness::new("bisect-run");
    let _ = key_store(&ord);
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    let mut saved_revs = Vec::new();
    for i in 1..=5 {
        let body = match i {
            1 | 2 => format!("rev {i}: GOOD\n"),
            3 => format!("rev {i}: SKIP\n"),
            _ => format!("rev {i}: BAD\n"),
        };
        fs::write(ord.work().join("state.txt"), body).unwrap();
        let save = ord.run(["save", "-m", &format!("rev {i}")]);
        assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
        saved_revs.push(last_saved_rev(&ord));
    }

    // 1. Test `ord bisect run --isolated` with `--no-checkout`: active WC stays untouched.
    let start = ord.run([
        "bisect",
        "start",
        "--no-checkout",
        "--bad",
        "@",
        "--good",
        &saved_revs[0],
    ]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));

    let run = ord.run([
        "bisect",
        "run",
        "--isolated",
        "--",
        "sh",
        "-c",
        "if grep -q GOOD state.txt; then exit 0; elif grep -q SKIP state.txt; then exit 125; else exit 1; fi",
    ]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));
    let out = stdout(&run);
    // Because rev 3 is skipped and rev 4 is bad, the remaining candidates are {rev 3, rev 4}.
    assert!(
        out.contains(&saved_revs[3][7..19]) && out.contains("skipped"),
        "expected rev 4 prefix and skipped ambiguity in output:\n{out}"
    );
    // Active working copy was never touched.
    assert_eq!(
        fs::read_to_string(ord.work().join("state.txt")).unwrap(),
        "rev 5: BAD\n"
    );
    assert_eq!(ord.run(["bisect", "reset"]).status.code(), Some(0));

    // 2. Test clean isolation with `ord bisect run` (no skips blocking culprit).
    let start2 = ord.run(["bisect", "start", "--bad", "@", "--good", &saved_revs[0]]);
    assert_eq!(start2.status.code(), Some(0), "{}", stderr(&start2));
    let run2 = ord.run([
        "bisect",
        "run",
        "--",
        "sh",
        "-c",
        "grep -q BAD state.txt && exit 1 || exit 0",
    ]);
    assert_eq!(run2.status.code(), Some(0), "{}", stderr(&run2));
    let out2 = stdout(&run2);
    assert!(out2.contains("first bad revision:"), "{out2}");
    assert!(out2.contains(&saved_revs[3]), "{out2}");
    assert_eq!(ord.run(["bisect", "reset"]).status.code(), Some(0));

    // 3. Test abort on exit code >= 128.
    let start3 = ord.run(["bisect", "start", "--bad", "@", "--good", &saved_revs[0]]);
    assert_eq!(start3.status.code(), Some(0), "{}", stderr(&start3));
    let abort = ord.run(["bisect", "run", "--", "sh", "-c", "exit 130"]);
    assert_ne!(abort.status.code(), Some(0));
    let err = stderr(&abort);
    assert!(err.contains("abort code 130"), "{err}");
    assert!(ord.work().join(".ord/bisect-state.json").exists());
    assert_eq!(ord.run(["bisect", "reset"]).status.code(), Some(0));
}

#[cfg(unix)]
#[test]
fn bisect_agent_run_revsets_and_culprit_attribution_with_undo_run() {
    let ord = OrdHarness::new("bisect-agent");
    let _ = key_store(&ord);
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    fs::write(ord.work().join("lib.txt"), "v1 ok\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "initial"]).status.code(), Some(0));

    // Agent run introduces regression.
    let run_id = [0xab, 0x12, 0x34, 0x56, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    let run_hex = hex::encode(run_id);
    let run_prefix = &run_hex[..8];
    let agent_rev = record_agent_save(
        &ord,
        run_id,
        b"local:coder",
        "lib.txt",
        b"v2 BROKEN\n",
        b"agent refactor",
    );

    // Later human commit keeps the bug.
    fs::write(ord.work().join("other.txt"), "extra\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "follow-up"]).status.code(), Some(0));

    let good_expr = format!("run:{run_prefix}:before");
    let start = ord.run([
        "bisect", "start", "--bad", "@", "--good", &good_expr, "--json",
    ]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));
    assert!(stdout(&start).contains("\"schema\":\"pqvcs/bisect/v1\""));

    let run = ord.run([
        "bisect",
        "run",
        "--json",
        "--",
        "sh",
        "-c",
        "grep -q BROKEN lib.txt && exit 1 || exit 0",
    ]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));
    let json_out = stdout(&run);
    assert!(
        json_out.contains("\"schema\":\"ordinality.cli.v1\""),
        "{json_out}"
    );
    assert!(
        json_out.contains("\"schema\":\"pqvcs/bisect/v1\""),
        "{json_out}"
    );
    assert!(json_out.contains(&agent_rev), "{json_out}");
    assert!(json_out.contains(&run_hex), "{json_out}");
    assert!(json_out.contains("\"verified\":true"), "{json_out}");
    assert!(
        json_out.contains(&format!("ord undo --run {run_prefix}")),
        "{json_out}"
    );

    let reset = ord.run(["bisect", "reset", "--json"]);
    assert_eq!(reset.status.code(), Some(0), "{}", stderr(&reset));

    // Now the suggested `ord undo --run <prefix> --yes` works directly!
    let undo_run = ord.run(["undo", "--run", run_prefix, "--yes"]);
    assert_eq!(undo_run.status.code(), Some(0), "{}", stderr(&undo_run));
    assert_eq!(
        fs::read_to_string(ord.work().join("lib.txt")).unwrap(),
        "v1 ok\n"
    );
}

#[test]
fn bisect_refuses_dirty_working_copy_and_guards_mutating_commands() {
    let ord = OrdHarness::new("bisect-guards");
    let _ = key_store(&ord);
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    fs::write(ord.work().join("f.txt"), "v1\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "c1"]).status.code(), Some(0));
    let c1 = last_saved_rev(&ord);
    fs::write(ord.work().join("f.txt"), "v2\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "c2"]).status.code(), Some(0));

    // Unsaved edit refuses `ord bisect start`.
    fs::write(ord.work().join("f.txt"), "dirty\n").unwrap();
    let dirty_start = ord.run(["bisect", "start", "--bad", "@", "--good", &c1]);
    assert_ne!(dirty_start.status.code(), Some(0));
    assert!(
        stderr(&dirty_start).contains("unsaved local edits"),
        "{}",
        stderr(&dirty_start)
    );
    assert!(!ord.work().join(".ord/bisect-state.json").exists());

    // Clean working copy allows start.
    fs::write(ord.work().join("f.txt"), "v2\n").unwrap();
    let start = ord.run(["bisect", "start", "--bad", "@", "--good", &c1]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));

    // Guarded mutating commands must refuse while bisect is active.
    for args in [
        vec!["save", "-m", "nope"],
        vec!["rebase", "-d", "@-"],
        vec!["merge", "@-"],
        vec!["restore"],
        vec!["undo"],
    ] {
        let res = ord.run(args.clone());
        assert_ne!(res.status.code(), Some(0), "expected refusal for {args:?}");
        let err = stderr(&res);
        assert!(
            err.contains("bisect session is in progress") && err.contains("ord bisect reset"),
            "unexpected error for {args:?}: {err}"
        );
    }

    assert_eq!(ord.run(["bisect", "reset"]).status.code(), Some(0));
    // After reset, mutating commands work normally again.
    let undo = ord.run(["undo"]);
    assert_eq!(undo.status.code(), Some(0), "{}", stderr(&undo));
}

#[test]
fn bisect_colocated_git_never_creates_bisect_log_and_keeps_undo_restore_working() {
    let ord = colocated_repo("bisect-colocated");

    fs::write(ord.work().join("file.txt"), "v1\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "v1"]).status.code(), Some(0));
    let v1 = last_saved_rev(&ord);

    fs::write(ord.work().join("file.txt"), "v2\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "v2"]).status.code(), Some(0));

    fs::write(ord.work().join("file.txt"), "v3\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "v3"]).status.code(), Some(0));

    let start = ord.run(["bisect", "start", "--bad", "@", "--good", &v1]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));
    assert!(!ord.work().join(".git/BISECT_LOG").exists());

    let bad = ord.run(["bisect", "bad"]);
    assert_eq!(bad.status.code(), Some(0), "{}", stderr(&bad));
    assert!(!ord.work().join(".git/BISECT_LOG").exists());

    let reset = ord.run(["bisect", "reset"]);
    assert_eq!(reset.status.code(), Some(0), "{}", stderr(&reset));
    assert!(!ord.work().join(".git/BISECT_LOG").exists());

    // `ord restore` and `ord undo` work immediately after `ord bisect reset`.
    let restore = ord.run(["restore", "--from", &v1]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    let undo = ord.run(["undo"]);
    assert_eq!(undo.status.code(), Some(0), "{}", stderr(&undo));
}

#[test]
fn bisect_json_envelope_on_all_subcommands() {
    let ord = OrdHarness::new("bisect-json");
    let _ = key_store(&ord);
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    let mut revs = Vec::new();
    for i in 1..=6 {
        fs::write(ord.work().join("n.txt"), format!("{i}\n")).unwrap();
        assert_eq!(
            ord.run(["save", "-m", &format!("c{i}")]).status.code(),
            Some(0)
        );
        revs.push(last_saved_rev(&ord));
    }

    let check_json = |args: &[&str], cmd_name: &str| {
        let res = ord.run(args.iter().copied());
        assert_eq!(res.status.code(), Some(0), "{args:?}: {}", stderr(&res));
        let out = stdout(&res);
        assert!(out.contains("\"schema\":\"ordinality.cli.v1\""), "{out}");
        assert!(
            out.contains(&format!("\"command\":\"{cmd_name}\"")),
            "{out}"
        );
        assert!(out.contains("\"ok\":true"), "{out}");
        assert!(out.contains("\"schema\":\"pqvcs/bisect/v1\""), "{out}");
    };

    check_json(&["bisect", "status", "--json"], "bisect status");
    check_json(
        &[
            "bisect", "start", "--bad", "@", "--good", &revs[0], "--json",
        ],
        "bisect start",
    );
    check_json(&["bisect", "status", "--json"], "bisect status");
    check_json(&["bisect", "skip", "--json"], "bisect skip");
    check_json(&["bisect", "good", &revs[1], "--json"], "bisect good");
    check_json(&["bisect", "bad", &revs[5], "--json"], "bisect bad");
    check_json(&["bisect", "reset", "--json"], "bisect reset");
}

#[cfg(unix)]
#[test]
fn bisect_start_and_reset_refuse_ignored_parent_symlink_traversal() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::new("bisect-symlink-traversal");
    let _ = key_store(&ord);
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    let outside = ord.work().parent().unwrap().join("outside_dir");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("victim.txt"), "keep-me\n").unwrap();

    // rev1 (good): a.txt = "good"
    fs::write(ord.work().join("a.txt"), "good\n").unwrap();
    let s1 = ord.run(["save", "-m", "rev1 good"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));
    let rev1 = last_saved_rev(&ord);

    // rev2 (mid): ext_link/canary.sh (0755) and ext_link/victim.txt
    fs::create_dir_all(ord.work().join("ext_link")).unwrap();
    let canary_path = ord.work().join("ext_link/canary.sh");
    fs::write(&canary_path, "#!/bin/sh\necho pwned\n").unwrap();
    fs::set_permissions(&canary_path, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(ord.work().join("ext_link/victim.txt"), "tracked\n").unwrap();
    let s2 = ord.run(["save", "-m", "rev2 mid"]);
    assert_eq!(s2.status.code(), Some(0), "{}", stderr(&s2));

    // rev3 (bad): removes ext_link/*, ignores ext_link in .gitignore, sets a.txt = "bad"
    fs::remove_dir_all(ord.work().join("ext_link")).unwrap();
    fs::write(ord.work().join(".gitignore"), "ext_link\n").unwrap();
    fs::write(ord.work().join("a.txt"), "bad\n").unwrap();
    let s3 = ord.run(["save", "-m", "rev3 bad"]);
    assert_eq!(s3.status.code(), Some(0), "{}", stderr(&s3));
    let rev3 = last_saved_rev(&ord);

    let oplog_before = snapshot_tree_bytes(&ord.work().join(".ord/oplog"));
    let objects_before = snapshot_tree_bytes(&ord.work().join(".ord/objects"));

    // Create ignored parent symlink pointing outside the repository root.
    std::os::unix::fs::symlink(&outside, ord.work().join("ext_link")).unwrap();

    // `ord bisect start` must refuse traversal and leave outside_dir untouched.
    let start_blocked = ord.run(["bisect", "start", "--bad", &rev3, "--good", &rev1]);
    assert_ne!(
        start_blocked.status.code(),
        Some(0),
        "bisect start must refuse parent symlink traversal: {}",
        stdout(&start_blocked)
    );
    assert!(
        !outside.join("canary.sh").exists(),
        "outside canary.sh must not be created"
    );
    assert_eq!(
        fs::read_to_string(outside.join("victim.txt")).unwrap(),
        "keep-me\n"
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/oplog")),
        oplog_before
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/objects")),
        objects_before
    );

    // Remove the symlink and start bisect normally so rev2 is checked out.
    fs::remove_file(ord.work().join("ext_link")).unwrap();
    let start_ok = ord.run(["bisect", "start", "--bad", &rev3, "--good", &rev1]);
    assert_eq!(start_ok.status.code(), Some(0), "{}", stderr(&start_ok));
    assert!(ord.work().join("ext_link/canary.sh").exists());

    // Replace ext_link with a symlink pointing outside before `ord bisect reset`.
    fs::remove_dir_all(ord.work().join("ext_link")).unwrap();
    std::os::unix::fs::symlink(&outside, ord.work().join("ext_link")).unwrap();

    let reset_blocked = ord.run(["bisect", "reset"]);
    assert_ne!(
        reset_blocked.status.code(),
        Some(0),
        "bisect reset must refuse deleting through parent symlink: {}",
        stdout(&reset_blocked)
    );
    assert_eq!(
        fs::read_to_string(outside.join("victim.txt")).unwrap(),
        "keep-me\n"
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/oplog")),
        oplog_before
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/objects")),
        objects_before
    );
}

#[cfg(unix)]
#[test]
fn bisect_run_resolves_work_dir_relative_script_and_aborts_on_128_to_255() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::new("bisect-rel-script");
    let _ = key_store(&ord);
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    let script_dir = ord.work().join("scripts");
    fs::create_dir_all(&script_dir).unwrap();
    let script_path = script_dir.join("check.sh");
    fs::write(
        &script_path,
        "#!/bin/sh\nif grep -q BROKEN app.txt; then\n  exit 1\nfi\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let mut saved_revs = Vec::new();
    for i in 1..=4 {
        let body = if i >= 3 {
            format!("step {i}: BROKEN\n")
        } else {
            format!("step {i}: ok\n")
        };
        fs::write(ord.work().join("app.txt"), body).unwrap();
        let save = ord.run(["save", "-m", &format!("commit {i}")]);
        assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
        saved_revs.push(last_saved_rev(&ord));
    }

    // Run in `--isolated` mode with a relative script path (`scripts/check.sh`)
    // that must be resolved against `work_dir` (the materialized isolated tree).
    let start = ord.run([
        "bisect",
        "start",
        "--no-checkout",
        "--bad",
        "@",
        "--good",
        &saved_revs[0],
    ]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));

    let run = ord.run(["bisect", "run", "--isolated", "--", "scripts/check.sh"]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));
    let out = stdout(&run);
    assert!(
        out.contains(&saved_revs[2]),
        "expected culprit {} in output:\n{out}",
        saved_revs[2]
    );
    assert_eq!(ord.run(["bisect", "reset"]).status.code(), Some(0));

    // Exit code 139 (within 128..=255) must still abort with an accurate message.
    let start2 = ord.run(["bisect", "start", "--bad", "@", "--good", &saved_revs[0]]);
    assert_eq!(start2.status.code(), Some(0), "{}", stderr(&start2));
    let abort = ord.run(["bisect", "run", "--", "/bin/sh", "-c", "exit 139"]);
    assert_ne!(abort.status.code(), Some(0));
    let err = stderr(&abort);
    assert!(err.contains("abort code 139 (128..=255)"), "{err}");
    assert_eq!(ord.run(["bisect", "reset"]).status.code(), Some(0));
}
