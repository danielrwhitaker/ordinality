//! Integration tests for `ord doctor` (read-only orphan scanner) and the
//! `ord gc` pre-prune safety guard + human-only `--force` RESCUE (9) path.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::checkout;
use pqvcs_cli::wc::RESCUE_DESCRIPTION;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::{self as common, OrdHarness};

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn doctor_clean_repo_reports_healthy_human_and_json_without_mutating_ord() {
    let ord = OrdHarness::new("doctor-clean");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("hello.txt"), b"hello world\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");
    let before = snapshot_tree(&ord_dir);

    let human = ord.run(["doctor"]);
    assert_ok(&human, "doctor");
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(human_stdout.contains("doctor: healthy"), "{human_stdout}");
    assert!(human_stdout.contains("kept:"), "{human_stdout}");

    let json_out = ord.run(["doctor", "--json"]);
    assert_ok(&json_out, "doctor --json");
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    assert!(
        json_stdout.contains("\"schema\":\"ordinality.cli.v1\""),
        "{json_stdout}"
    );
    assert!(
        json_stdout.contains("\"command\":\"doctor\""),
        "{json_stdout}"
    );
    assert!(json_stdout.contains("\"ok\":true"), "{json_stdout}");
    assert!(
        json_stdout.contains("\"schema\":\"ordinality.doctor.v1\""),
        "{json_stdout}"
    );
    assert!(json_stdout.contains("\"healthy\":true"), "{json_stdout}");
    assert!(
        json_stdout.contains("\"blocking_gc\":false"),
        "{json_stdout}"
    );
    assert!(json_stdout.contains("\"orphans\":[]"), "{json_stdout}");

    let after = snapshot_tree(&ord_dir);
    assert_eq!(
        before, after,
        "ord doctor must not mutate any byte under .ord"
    );
}

#[test]
fn doctor_detects_all_seven_orphan_classes_and_never_mutates_ord() {
    let ord = OrdHarness::new("doctor-all-seven");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("tracked.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    // Plant classes 1, 3, 6 via oplog/store under LockMode::Write, plus markers & stale locks.
    let dead_run = [0x42u8; 16];
    let dead_run_hex = hex::encode(dead_run);
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let ks = KeyStore::file(ord.key_dir());
        let mut stderr = Vec::new();
        let device = device_signer(&repo, &ks, &mut stderr).unwrap();

        // Class 1: Dead agent run (RUN_START open + unlocked .ord/runs/<run>/active).
        let now = SystemClock.now();
        let agent = common::agent_signer(&repo, &device, dead_run, b"test-agent", true);
        let view = common::current_view(&repo, &idx);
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
        let run_dir = repo.dir().join("runs").join(&dead_run_hex);
        fs::create_dir_all(&run_dir).unwrap();
        File::create(run_dir.join("active")).unwrap();

        // Class 3: Unreferenced RESCUE (9) revision (unpublished local-only revision).
        let rescue_blob = Blob {
            content: b"rescued content\n".to_vec(),
        }
        .encode()
        .unwrap();
        let rescue_blob_id = repo.store().put(&rescue_blob).unwrap();
        let rescue_tree = Tree::new(vec![TreeEntry {
            name: b"rescued.txt".to_vec(),
            kind: EntryKind::File,
            target: rescue_blob_id,
        }])
        .unwrap()
        .encode()
        .unwrap();
        let rescue_tree_id = repo.store().put(&rescue_tree).unwrap();
        let rescue_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![view.working_copy.clone()],
            predecessors: Vec::new(),
            tree: rescue_tree_id.clone(),
            description: RESCUE_DESCRIPTION.to_vec(),
            time: now,
        };
        let rescue_rev = repo.store().put(&rescue_change.encode().unwrap()).unwrap();
        record(
            &repo,
            &mut idx,
            &device,
            op_type::RESCUE,
            &view,
            std::slice::from_ref(&rescue_rev),
            None,
        )
        .unwrap();

        // Class 6: Parked Git commit View branch `parked:main:1`.
        let parked_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![view.working_copy.clone()],
            predecessors: Vec::new(),
            tree: rescue_tree_id,
            description: b"parked commit".to_vec(),
            time: now,
        };
        let parked_rev = repo.store().put(&parked_change.encode().unwrap()).unwrap();
        let mut branches = view.branches().to_vec();
        branches.push((b"parked:main:1".to_vec(), parked_rev.clone()));
        let parked_view =
            View::new_with_tags(view.working_copy.clone(), branches, view.tags().to_vec()).unwrap();
        record(
            &repo,
            &mut idx,
            &device,
            op_type::SNAPSHOT,
            &parked_view,
            std::slice::from_ref(&parked_rev),
            None,
        )
        .unwrap();

        // Class 4: Interrupted checkout marker (`.ord/checkout-pending`).
        fs::write(checkout::marker_path(&repo), b"pending").unwrap();

        // Class 5: Interrupted Git export marker (`.ord/git/export-pending`).
        let git_meta = repo.dir().join("git");
        fs::create_dir_all(&git_meta).unwrap();
        fs::write(git_meta.join("export-pending"), b"pending").unwrap();

        // Class 7: Stale unknown run lock + foreign/missing linked workspace root.
        let stale_run_dir = repo
            .dir()
            .join("runs")
            .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        fs::create_dir_all(&stale_run_dir).unwrap();
        File::create(stale_run_dir.join("active")).unwrap();
        let ws_dir = repo.dir().join("workspaces").join("bbbbbbbbbbbbbbbb");
        fs::create_dir_all(&ws_dir).unwrap();
        fs::write(ws_dir.join("root"), b"C:\\Users\\dev\\missing-ws\n").unwrap();
    }

    // Class 2: Unsaved working-copy edit on disk.
    fs::write(ord.work().join("tracked.txt"), b"v2 unsaved\n").unwrap();

    let ord_dir = ord.work().join(".ord");
    let before = snapshot_tree(&ord_dir);

    let human = ord.run(["doctor"]);
    assert_ok(&human, "doctor with all 7 classes");
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(human_stdout.contains("[dead agent run]"), "{human_stdout}");
    assert!(human_stdout.contains("[unsaved files]"), "{human_stdout}");
    assert!(
        human_stdout.contains("[unpublished revision]"),
        "{human_stdout}"
    );
    assert!(
        human_stdout.contains("[interrupted checkout]"),
        "{human_stdout}"
    );
    assert!(
        human_stdout.contains("[interrupted Git export]"),
        "{human_stdout}"
    );
    assert!(
        human_stdout.contains("[parked Git commit]"),
        "{human_stdout}"
    );
    assert!(
        human_stdout.contains("[stale lock or workspace root]"),
        "{human_stdout}"
    );
    assert!(
        human_stdout.contains(&format!("ord agent close {}", &dead_run_hex[..8])),
        "{human_stdout}"
    );
    assert!(human_stdout.contains("ord save"), "{human_stdout}");
    assert!(
        human_stdout.contains("ord restore --from"),
        "{human_stdout}"
    );
    assert!(human_stdout.contains("ord status"), "{human_stdout}");
    assert!(human_stdout.contains("ord git sync"), "{human_stdout}");
    assert!(human_stdout.contains("ord rebase -s"), "{human_stdout}");

    let json_out = ord.run(["doctor", "--json"]);
    assert_ok(&json_out, "doctor --json with all 7 classes");
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    for class in [
        "\"class\":\"dead_agent_run\"",
        "\"class\":\"unsaved_files\"",
        "\"class\":\"unpublished_revision\"",
        "\"class\":\"interrupted_checkout\"",
        "\"class\":\"interrupted_git_export\"",
        "\"class\":\"parked_git_commit\"",
        "\"class\":\"stale_lock_or_root\"",
    ] {
        assert!(
            json_stdout.contains(class),
            "missing {class} in {json_stdout}"
        );
    }
    assert!(json_stdout.contains("\"healthy\":false"), "{json_stdout}");
    assert!(
        json_stdout.contains("\"blocking_gc\":true"),
        "{json_stdout}"
    );
    assert!(
        json_stdout.contains("\"reachable_elsewhere\":false"),
        "{json_stdout}"
    );

    let after = snapshot_tree(&ord_dir);
    assert_eq!(
        before, after,
        "ord doctor must be strictly read-only (zero byte changes under .ord)"
    );
}

#[test]
fn doctor_does_not_hang_behind_active_writer_lock() {
    let ord = OrdHarness::new("doctor-nonblocking-lock");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    // Hold an exclusive write lock on `.ord/lock` while invoking `ord doctor --json`.
    let _write_lock = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let out = ord.run(["doctor", "--json"]);
    assert_ok(&out, "doctor --json while write lock held");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"class\":\"stale_lock_or_root\""),
        "{stdout}"
    );
    assert!(stdout.contains("\".ord/lock\""), "{stdout}");
}

#[test]
fn gc_refuses_when_orphans_or_markers_exist_and_deletes_zero_files() {
    let ord = OrdHarness::new("gc-refuse-guard");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    // Plant unreachable loose object, temp file, and old discarded sidecar.
    let (orphan_path, temp_path, sidecar_path) = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let blob = Blob {
            content: b"unreachable orphan".to_vec(),
        }
        .encode()
        .unwrap();
        let id = repo.store().put(&blob).unwrap();
        let orphan_path = repo.store().object_path(&id);

        let temp_dir = repo.dir().join("objects/sha384/ab");
        fs::create_dir_all(&temp_dir).unwrap();
        let temp_path = temp_dir.join(".tmp-12345-0");
        fs::write(&temp_path, b"temp").unwrap();

        let sidecar_path = repo.dir().join("oplog.discarded-1000-0");
        fs::write(&sidecar_path, b"old sidecar").unwrap();

        (orphan_path, temp_path, sidecar_path)
    };

    // Plant an unsaved working-copy edit and an interrupted checkout marker.
    fs::write(ord.work().join("file.txt"), b"v2 unsaved\n").unwrap();
    fs::write(ord.work().join(".ord/checkout-pending"), b"pending").unwrap();

    // 1. `ord gc --dry-run --json` remains strictly read-only under LockMode::Read
    //    and reports that the safety guard would block a real run.
    let ord_dir = ord.work().join(".ord");
    let before_dry = snapshot_tree(&ord_dir);
    {
        let _read_lock = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let dry_out = ord.run(["gc", "--dry-run", "--json"]);
        assert_ok(&dry_out, "gc --dry-run --json");
        let stdout = String::from_utf8(dry_out.stdout).unwrap();
        assert!(stdout.contains("\"dry_run\":true"), "{stdout}");
        assert!(stdout.contains("\"guard_blocked\":true"), "{stdout}");
        assert!(stdout.contains("\"class\":\"unsaved_files\""), "{stdout}");
        assert!(
            stdout.contains("\"class\":\"interrupted_checkout\""),
            "{stdout}"
        );
    }
    assert_eq!(
        before_dry,
        snapshot_tree(&ord_dir),
        "gc --dry-run must not modify .ord"
    );

    // 2. Real `ord gc` refuses, prints R11 grammar, and deletes zero files.
    let gc_human = ord.run(["gc"]);
    assert_ne!(
        gc_human.status.code(),
        Some(0),
        "ord gc must refuse when blocking orphans exist"
    );
    let stderr = String::from_utf8(gc_human.stderr).unwrap();
    assert!(stderr.contains("gc refused:"), "{stderr}");
    assert!(stderr.contains("kept:"), "{stderr}");
    assert!(stderr.contains("next:"), "{stderr}");
    assert!(orphan_path.exists(), "unreachable object must be kept");
    assert!(temp_path.exists(), "temp file must be kept");
    assert!(sidecar_path.exists(), "discarded sidecar must be kept");

    // 3. `ord gc --json` emits stable `gc_blocked_by_orphans` error in `ordinality.cli.v1`.
    let gc_json = ord.run(["gc", "--json"]);
    assert_ne!(gc_json.status.code(), Some(0));
    let json_err = String::from_utf8(gc_json.stderr).unwrap();
    assert!(
        json_err.contains("\"schema\":\"ordinality.cli.v1\""),
        "{json_err}"
    );
    assert!(json_err.contains("\"command\":\"gc\""), "{json_err}");
    assert!(json_err.contains("\"ok\":false"), "{json_err}");
    assert!(
        json_err.contains("\"kind\":\"gc_blocked_by_orphans\""),
        "{json_err}"
    );
    assert!(orphan_path.exists());
    assert!(temp_path.exists());
    assert!(sidecar_path.exists());
}

#[test]
fn gc_force_refused_in_agent_env_and_records_rescue_for_human() {
    let ord = OrdHarness::new("gc-force-rescue");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    // Plant an unreachable loose object and old sidecar to prove pruning happens on human --force.
    let (orphan_path, sidecar_path) = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let blob = Blob {
            content: b"unreachable garbage".to_vec(),
        }
        .encode()
        .unwrap();
        let id = repo.store().put(&blob).unwrap();
        let orphan_path = repo.store().object_path(&id);
        let sidecar_path = repo.dir().join("oplog.discarded-1000-0");
        fs::write(&sidecar_path, b"old sidecar").unwrap();
        (orphan_path, sidecar_path)
    };

    // Create unsaved working-copy edits on disk.
    fs::write(ord.work().join("unsaved.txt"), b"precious unsaved data\n").unwrap();

    // 1. Agent run env (`ORD_AGENT_RUN`) must be refused.
    let agent_run_out = ord
        .command(["gc", "--force", "--json"])
        .env("ORD_AGENT_RUN", "0123456789abcdef0123456789abcdef")
        .output()
        .unwrap();
    assert_ne!(agent_run_out.status.code(), Some(0));
    let agent_run_err = String::from_utf8(agent_run_out.stderr).unwrap();
    assert!(
        agent_run_err.contains("\"kind\":\"agent_gc_force\""),
        "{agent_run_err}"
    );
    assert!(orphan_path.exists());
    assert!(sidecar_path.exists());

    // 2. Agent key env (`ORD_AGENT_KEY`) must also be refused.
    let agent_key_out = ord
        .command(["gc", "--force", "--json"])
        .env("ORD_AGENT_KEY", "some-agent-key-value")
        .output()
        .unwrap();
    assert_ne!(agent_key_out.status.code(), Some(0));
    let agent_key_err = String::from_utf8(agent_key_out.stderr).unwrap();
    assert!(
        agent_key_err.contains("\"kind\":\"agent_gc_force\""),
        "{agent_key_err}"
    );
    assert!(orphan_path.exists());
    assert!(sidecar_path.exists());

    // 3. Human `ord gc --force --json` records a `RESCUE` (9) op and then prunes.
    let human_force = ord.run(["gc", "--force", "--json"]);
    assert_ok(&human_force, "human gc --force --json");
    let stdout = String::from_utf8(human_force.stdout).unwrap();
    assert!(stdout.contains("\"ok\":true"), "{stdout}");
    assert!(
        !stdout.contains("\"rescued_revision\":null"),
        "expected non-null rescued_revision in {stdout}"
    );
    assert!(!orphan_path.exists(), "unreachable object should be pruned");
    assert!(!sidecar_path.exists(), "old sidecar should be pruned");

    // Verify the `RESCUE` (9) op exists in the oplog and holds `unsaved.txt`.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let rescue_op = idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::RESCUE)
            .expect("expected a RESCUE (9) operation in oplog");
        let rescue_rev = rescue_op
            .created
            .first()
            .expect("rescue op creates a revision");
        let change = common::load_change(&repo, rescue_rev);
        assert_eq!(change.description, RESCUE_DESCRIPTION);
        let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
        let entry = tree
            .get(b"unsaved.txt")
            .expect("rescued tree must contain unsaved.txt");
        let blob = Blob::decode(&repo.store().get(&entry.target).unwrap()).unwrap();
        assert_eq!(blob.content, b"precious unsaved data\n");
    }

    assert_ok(&ord.run(["verify"]), "verify after gc --force");
}

#[test]
fn doctor_colocated_git_reports_reachability_for_exported_and_parked_commits() {
    let ord = OrdHarness::new("doctor-colocated-reachability");
    // Initialize a Git repository and colocate ord.
    pqvcs_cli_test_support::git::init_git_on_branch(&ord, "main");
    pqvcs_cli_test_support::git::append_git_config(
        &ord,
        "\n[user]\n\tname = Test User\n\temail = test@example.com\n",
    );

    assert_ok(&ord.run(["init"]), "ord init colocated");
    fs::write(ord.work().join("hello.txt"), b"published\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "published commit"]), "save");

    // Plant:
    // - `parked:main:1` pointing to the ALREADY-EXPORTED `main` revision (reachable_elsewhere=true, blocks_gc=false)
    // - `parked:main:2` pointing to a LOCAL-ONLY revision (reachable_elsewhere=false, blocks_gc=true)
    // - `local-only-branch` pointing to a LOCAL-ONLY revision not exported to Git (unpublished_revision)
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let ks = KeyStore::file(ord.key_dir());
        let mut stderr = Vec::new();
        let device = device_signer(&repo, &ks, &mut stderr).unwrap();
        let view = common::current_view(&repo, &idx);
        let main_rev = view
            .branches()
            .iter()
            .find(|(name, _)| name == b"main")
            .map(|(_, rev)| rev.clone())
            .expect("main branch exists");

        let local_blob = Blob {
            content: b"local only\n".to_vec(),
        }
        .encode()
        .unwrap();
        let local_blob_id = repo.store().put(&local_blob).unwrap();
        let local_tree = Tree::new(vec![TreeEntry {
            name: b"local.txt".to_vec(),
            kind: EntryKind::File,
            target: local_blob_id,
        }])
        .unwrap()
        .encode()
        .unwrap();
        let local_tree_id = repo.store().put(&local_tree).unwrap();
        let local_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![main_rev.clone()],
            predecessors: Vec::new(),
            tree: local_tree_id,
            description: b"unexported local revision".to_vec(),
            time: SystemClock.now(),
        };
        let local_rev = repo.store().put(&local_change.encode().unwrap()).unwrap();

        let mut branches = view.branches().to_vec();
        branches.push((b"parked:main:1".to_vec(), main_rev));
        branches.push((b"parked:main:2".to_vec(), local_rev.clone()));
        branches.push((b"local-only-branch".to_vec(), local_rev.clone()));
        let new_view =
            View::new_with_tags(view.working_copy.clone(), branches, view.tags().to_vec()).unwrap();
        record(
            &repo,
            &mut idx,
            &device,
            op_type::SNAPSHOT,
            &new_view,
            std::slice::from_ref(&local_rev),
            None,
        )
        .unwrap();
    }

    let out = ord.run(["doctor", "--json"]);
    assert_ok(&out, "doctor --json colocated");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"id\":\"parked:main:1\"")
            && stdout.contains("\"reachable_elsewhere\":true")
            && stdout.contains("\"git:refs/heads/main\""),
        "expected parked:main:1 to be reachable elsewhere via git:refs/heads/main:\n{stdout}"
    );
    assert!(
        stdout.contains("\"id\":\"parked:main:2\"")
            && stdout.contains("\"reachable_elsewhere\":false"),
        "expected parked:main:2 to be local-only:\n{stdout}"
    );
    assert!(
        stdout.contains("\"class\":\"unpublished_revision\"")
            && stdout.contains("local-only-branch"),
        "expected local-only-branch to be reported as unpublished_revision:\n{stdout}"
    );
}

#[test]
fn doctor_handles_outside_nested_and_corrupt_config_repositories() {
    let ord = OrdHarness::new("doctor-outside-nested-corrupt");

    // 1. Outside a repository: `in_repository: false`, `healthy: true`, info check.
    let outside = ord.run(["doctor", "--json"]);
    assert_ok(&outside, "doctor --json outside repo");
    let outside_stdout = String::from_utf8(outside.stdout).unwrap();
    assert!(
        outside_stdout.contains("\"in_repository\":false")
            && outside_stdout.contains("\"healthy\":true")
            && outside_stdout.contains("\"name\":\"repository\",\"status\":\"info\",\"message\":\"not inside an ord repository\""),
        "unexpected doctor output outside repo:\n{outside_stdout}"
    );

    // 2. Inside a 4-level nested subdirectory with repo-local preferences.
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run(["config", "set", "--local", "user.name", "Doctor Tester"]),
        "config set --local user.name",
    );
    let nested = ord.work().join("a").join("b").join("c").join("d");
    fs::create_dir_all(&nested).unwrap();

    let inside = ord
        .command(["doctor", "--json"])
        .current_dir(&nested)
        .output()
        .unwrap();
    assert_ok(&inside, "doctor --json from nested subdir");
    let inside_stdout = String::from_utf8(inside.stdout).unwrap();
    assert!(
        inside_stdout.contains("\"in_repository\":true")
            && inside_stdout.contains("\"healthy\":true")
            && inside_stdout.contains("\"name\":\"repository\",\"status\":\"ok\"")
            && inside_stdout.contains("user.name configured"),
        "unexpected doctor output from nested subdir:\n{inside_stdout}"
    );

    // 3. Corrupt `.ord/config`: reports `in_repository: true`, `healthy: false`, and error check.
    fs::write(ord.work().join(".ord/config"), b"corrupt config payload\n").unwrap();

    let corrupt_json = ord
        .command(["doctor", "--json"])
        .current_dir(&nested)
        .output()
        .unwrap();
    assert_eq!(corrupt_json.status.code(), Some(1));
    let corrupt_stdout = String::from_utf8(corrupt_json.stdout).unwrap();
    assert!(
        corrupt_stdout.contains("\"in_repository\":true")
            && corrupt_stdout.contains("\"healthy\":false")
            && corrupt_stdout.contains("\"name\":\"repository\",\"status\":\"error\""),
        "unexpected doctor --json output on corrupt config:\n{corrupt_stdout}"
    );

    let corrupt_human = ord.run(["doctor"]);
    assert_eq!(corrupt_human.status.code(), Some(1));
    let corrupt_human_stdout = String::from_utf8(corrupt_human.stdout).unwrap();
    assert!(
        corrupt_human_stdout.contains("[error] repository:"),
        "expected [error] repository in human output:\n{corrupt_human_stdout}"
    );
}

#[test]
fn doctor_exits_one_on_corrupt_config_and_preferences_without_mutating_ord() {
    // 1. Corrupt `.ord/config`: both human and JSON exit 1 with complete stdout and empty stderr.
    let ord_cfg = OrdHarness::new("doctor-corrupt-config");
    assert_ok(&ord_cfg.run(["init", "--no-git"]), "init");
    fs::write(
        ord_cfg.work().join(".ord/config"),
        b"profile = invalid_value\n",
    )
    .unwrap();

    let ord_dir = ord_cfg.work().join(".ord");
    let before_cfg = snapshot_tree(&ord_dir);

    let human = ord_cfg.run(["doctor"]);
    assert_eq!(
        human.status.code(),
        Some(1),
        "expected exit 1 on corrupt config"
    );
    assert!(
        human.stderr.is_empty(),
        "expected empty stderr on doctor exit 1, got: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(
        human_stdout.contains("doctor: unhealthy"),
        "expected doctor: unhealthy header:\n{human_stdout}"
    );
    assert!(
        !human_stdout.contains("doctor: healthy"),
        "must not print doctor: healthy when repository check errors:\n{human_stdout}"
    );
    assert!(
        human_stdout.contains("[error]") && human_stdout.contains("repository:"),
        "expected repository error check:\n{human_stdout}"
    );

    let json_out = ord_cfg.run(["doctor", "--json"]);
    assert_eq!(
        json_out.status.code(),
        Some(1),
        "expected exit 1 on doctor --json with corrupt config"
    );
    assert!(
        json_out.stderr.is_empty(),
        "expected empty stderr on doctor --json exit 1, got: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    assert_eq!(
        json_stdout.lines().count(),
        1,
        "expected single complete JSON envelope on stdout:\n{json_stdout}"
    );
    assert!(
        json_stdout.contains("\"schema\":\"ordinality.cli.v1\"")
            && json_stdout.contains("\"command\":\"doctor\"")
            && json_stdout.contains("\"ok\":true")
            && json_stdout.contains("\"schema\":\"ordinality.doctor.v1\"")
            && json_stdout.contains("\"healthy\":false")
            && json_stdout.contains("\"status\":\"error\""),
        "unexpected doctor --json payload:\n{json_stdout}"
    );
    assert_eq!(
        before_cfg,
        snapshot_tree(&ord_dir),
        "ord doctor must not mutate .ord on corrupt config"
    );

    // 2. Valid repository with corrupt `.ord/preferences`: prints `doctor: unhealthy`, never `doctor: healthy`.
    let ord_prefs = OrdHarness::new("doctor-corrupt-prefs");
    assert_ok(&ord_prefs.run(["init", "--no-git"]), "init");
    fs::write(ord_prefs.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord_prefs.run(["save", "-m", "initial"]), "save");
    fs::write(
        ord_prefs.work().join(".ord/preferences"),
        b"this is not valid preferences syntax without equals\n",
    )
    .unwrap();

    let prefs_ord_dir = ord_prefs.work().join(".ord");
    let before_prefs = snapshot_tree(&prefs_ord_dir);

    let prefs_human = ord_prefs.run(["doctor"]);
    assert_eq!(
        prefs_human.status.code(),
        Some(1),
        "expected exit 1 on corrupt preferences"
    );
    assert!(
        prefs_human.stderr.is_empty(),
        "expected empty stderr on corrupt preferences, got: {}",
        String::from_utf8_lossy(&prefs_human.stderr)
    );
    let prefs_stdout = String::from_utf8(prefs_human.stdout).unwrap();
    assert!(
        prefs_stdout.contains("doctor: unhealthy"),
        "expected doctor: unhealthy header:\n{prefs_stdout}"
    );
    assert!(
        !prefs_stdout.contains("doctor: healthy"),
        "must not print doctor: healthy above preferences error:\n{prefs_stdout}"
    );
    assert!(
        prefs_stdout.contains("[error]") && prefs_stdout.contains("preferences:"),
        "expected preferences error check:\n{prefs_stdout}"
    );

    let prefs_json = ord_prefs.run(["doctor", "--json"]);
    assert_eq!(
        prefs_json.status.code(),
        Some(1),
        "expected exit 1 on doctor --json with corrupt preferences"
    );
    assert!(prefs_json.stderr.is_empty());
    let prefs_json_stdout = String::from_utf8(prefs_json.stdout).unwrap();
    assert_eq!(prefs_json_stdout.lines().count(), 1);
    assert!(
        prefs_json_stdout.contains("\"healthy\":false")
            && prefs_json_stdout.contains("\"in_repository\":true")
            && prefs_json_stdout.contains("\"orphans\":[]"),
        "unexpected doctor --json payload for corrupt preferences:\n{prefs_json_stdout}"
    );
    assert_eq!(
        before_prefs,
        snapshot_tree(&prefs_ord_dir),
        "ord doctor must not mutate .ord on corrupt preferences"
    );
}

#[test]
fn doctor_strict_fails_on_orphans_while_default_exits_zero() {
    let ord = OrdHarness::new("doctor-strict-mode");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("tracked.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    // Clean repo: `--strict` exits 0 in both human and JSON modes.
    assert_ok(&ord.run(["doctor", "--strict"]), "doctor --strict clean");
    assert_ok(
        &ord.run(["doctor", "--strict", "--json"]),
        "doctor --strict --json clean",
    );

    // Introduce an unsaved working-copy edit (non-fatal orphan item).
    fs::write(ord.work().join("tracked.txt"), b"v2 unsaved\n").unwrap();

    // Plain `ord doctor` still exits 0 when all checks pass.
    assert_ok(&ord.run(["doctor"]), "plain doctor with unsaved files");
    assert_ok(
        &ord.run(["doctor", "--json"]),
        "plain doctor --json with unsaved files",
    );

    // `ord doctor --strict` exits 1 in both human and JSON modes with empty stderr.
    let strict_human = ord.run(["doctor", "--strict"]);
    assert_eq!(
        strict_human.status.code(),
        Some(1),
        "expected exit 1 for doctor --strict with unsaved files"
    );
    assert!(strict_human.stderr.is_empty());
    let strict_stdout = String::from_utf8(strict_human.stdout).unwrap();
    assert!(strict_stdout.contains("[unsaved files]"), "{strict_stdout}");

    let strict_json = ord.run(["doctor", "--strict", "--json"]);
    assert_eq!(
        strict_json.status.code(),
        Some(1),
        "expected exit 1 for doctor --strict --json with unsaved files"
    );
    assert!(strict_json.stderr.is_empty());
    let strict_json_stdout = String::from_utf8(strict_json.stdout).unwrap();
    assert!(
        strict_json_stdout.contains("\"healthy\":false")
            && strict_json_stdout.contains("\"class\":\"unsaved_files\""),
        "{strict_json_stdout}"
    );
}

#[test]
fn doctor_stale_lock_and_root_guidance_avoids_circular_or_unix_only_commands() {
    let ord = OrdHarness::new("doctor-typed-guidance");
    pqvcs_cli_test_support::git::init_git_on_branch(&ord, "main");
    pqvcs_cli_test_support::git::append_git_config(
        &ord,
        "\n[user]\n\tname = Test User\n\temail = test@example.com\n",
    );
    assert_ok(&ord.run(["init"]), "init colocated");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    // Register a tracked secondary workspace in the View so `ord workspace forget <name>` is valid.
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let ks = KeyStore::file(ord.key_dir());
        let mut stderr = Vec::new();
        let device = device_signer(&repo, &ks, &mut stderr).unwrap();
        let view = common::current_view(&repo, &idx);
        let next_view = View::new_with_workspaces(
            view.working_copy.clone(),
            view.branches().to_vec(),
            view.tags().to_vec(),
            vec![(b"secondary".to_vec(), view.working_copy.clone())],
        )
        .unwrap();
        record(
            &repo,
            &mut idx,
            &device,
            op_type::WORKSPACE,
            &next_view,
            &[],
            None,
        )
        .unwrap();

        // Tracked workspace with missing root -> should recommend `ord workspace forget secondary`.
        let tracked_ws = repo.dir().join("workspaces").join("secondary");
        fs::create_dir_all(&tracked_ws).unwrap();
        fs::write(
            tracked_ws.join("root"),
            ord.work()
                .join("nonexistent-secondary")
                .to_string_lossy()
                .as_bytes(),
        )
        .unwrap();

        // Untracked workspace metadata with foreign OS path -> manual guidance.
        let foreign_ws = repo.dir().join("workspaces").join("foreignws");
        fs::create_dir_all(&foreign_ws).unwrap();
        fs::write(foreign_ws.join("root"), b"C:\\Users\\dev\\missing-ws\n").unwrap();

        // Stale unknown agent run lock -> manual guidance (no `ord verify`).
        let stale_run = repo
            .dir()
            .join("runs")
            .join("cccccccccccccccccccccccccccccccc");
        fs::create_dir_all(&stale_run).unwrap();
        File::create(stale_run.join("active")).unwrap();
    }

    // Colocated Git lock file -> manual OS-neutral guidance (no `rm .git/`).
    fs::write(ord.work().join(".git/index.lock"), b"lock").unwrap();

    let ord_dir = ord.work().join(".ord");
    let before = snapshot_tree(&ord_dir);

    let human = ord.run(["doctor"]);
    assert_ok(&human, "doctor with stale locks and roots");
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(
        !human_stdout.contains("next: run 'ord doctor'"),
        "must never emit circular ord doctor hint:\n{human_stdout}"
    );
    assert!(
        !human_stdout.contains("next: run 'ord verify'"),
        "must not emit read-only ord verify hint for locks:\n{human_stdout}"
    );
    assert!(
        !human_stdout.contains("rm .git/"),
        "must not emit Unix-only rm .git/ command:\n{human_stdout}"
    );
    assert!(
        human_stdout.contains("next: run 'ord workspace forget secondary'"),
        "expected executable forget command for tracked secondary workspace:\n{human_stdout}"
    );
    assert!(
        human_stdout
            .contains("next: confirm no Git process is running, then delete '.git/index.lock'"),
        "expected OS-neutral manual guidance for .git/index.lock:\n{human_stdout}"
    );

    let json_out = ord.run(["doctor", "--json"]);
    assert_ok(&json_out, "doctor --json with stale locks and roots");
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    assert!(
        !json_stdout.contains("rm .git/"),
        "JSON must not contain Unix-only rm .git/ command:\n{json_stdout}"
    );
    assert!(
        json_stdout.contains("\"recovery_command\":\"ord workspace forget secondary\"")
            && json_stdout
                .contains("\"recovery_guidance\":\"run 'ord workspace forget secondary'\""),
        "expected typed command + guidance for tracked workspace:\n{json_stdout}"
    );
    assert!(
        json_stdout.contains("\"recovery_command\":null")
            && json_stdout.contains("\"recovery_guidance\":\"confirm no Git process is running, then delete '.git/index.lock'\""),
        "expected null recovery_command + manual recovery_guidance for .git/index.lock:\n{json_stdout}"
    );

    // Verify `ord gc --dry-run --json` also emits additive `recovery_guidance` with nullable `recovery_command`.
    let gc_dry = ord.run(["gc", "--dry-run", "--json"]);
    assert_ok(&gc_dry, "gc --dry-run --json");
    let gc_dry_stdout = String::from_utf8(gc_dry.stdout).unwrap();
    assert!(
        gc_dry_stdout.contains("\"recovery_command\":null")
            && gc_dry_stdout.contains("\"recovery_guidance\":"),
        "expected typed recovery fields in gc --dry-run --json:\n{gc_dry_stdout}"
    );

    // Verify `ord gc` blocked message renders manual guidance without `next: run '...'` and never emits `rm .git/`.
    let gc_blocked = ord.run(["gc"]);
    assert_ne!(gc_blocked.status.code(), Some(0));
    let gc_err = String::from_utf8(gc_blocked.stderr).unwrap();
    assert!(
        !gc_err.contains("rm .git/") && !gc_err.contains("next: run 'ord doctor'"),
        "gc blocked error must not emit rm .git/ or circular ord doctor:\n{gc_err}"
    );
    assert!(
        gc_err.contains("next: run 'ord workspace forget secondary'")
            && gc_err
                .contains("next: confirm no Git process is running, then delete '.git/index.lock'"),
        "expected both command and manual guidance in gc blocked output:\n{gc_err}"
    );

    assert_eq!(before, snapshot_tree(&ord_dir));

    // Also verify active writer lock produces manual guidance (no circular `ord doctor`).
    {
        let _write_lock = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let locked_human = ord.run(["doctor"]);
        assert_ok(&locked_human, "doctor while write lock held");
        let locked_stdout = String::from_utf8(locked_human.stdout).unwrap();
        assert!(
            !locked_stdout.contains("next: run 'ord doctor'"),
            "active writer lock must not emit circular ord doctor hint:\n{locked_stdout}"
        );
        assert!(
            locked_stdout.contains("next: wait for the active ord process to finish, then retry"),
            "expected manual guidance for active writer lock:\n{locked_stdout}"
        );
    }
}
