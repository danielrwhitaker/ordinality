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
            tree: rescue_tree_id.clone(),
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
        checkout::begin(&repo, &rescue_tree_id, &rescue_tree_id).unwrap();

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
fn doctor_handles_torn_journal_and_corrupt_local_metadata_without_mutating_ord() {
    let ord = OrdHarness::new("doctor-corrupt-local-metadata");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    for i in 0..40 {
        fs::write(
            ord.work().join(format!("file_{i:02}.txt")),
            format!("content {i}\n"),
        )
        .unwrap();
    }
    assert_ok(&ord.run(["save", "-m", "initial"]), "save initial");

    // Trigger an incremental journal append by modifying one file and saving.
    fs::write(ord.work().join("file_00.txt"), b"updated v2\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "v2"]), "save v2");

    let ord_dir = ord.work().join(".ord");
    let state_path = ord_dir.join("wc-state");
    let journal_path = ord_dir.join("wc-state.journal");
    let wc_rev_path = ord_dir.join("wc-rev");
    let checkout_marker_path = ord_dir.join("checkout-pending");

    assert!(
        journal_path.exists(),
        "expected incremental .ord/wc-state.journal to exist after small save"
    );
    let orig_state = fs::read(&state_path).unwrap();
    let orig_journal = fs::read(&journal_path).unwrap();
    let orig_wc_rev = fs::read(&wc_rev_path).unwrap();

    // 1. Truncated `.ord/wc-state.journal` tail -> doctor exits 0, warns, never mutates `.ord`.
    fs::write(&journal_path, &orig_journal[..orig_journal.len() - 5]).unwrap();
    let before = snapshot_tree(&ord_dir);
    let human = ord.run(["doctor"]);
    assert_ok(&human, "doctor on torn journal");
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(
        human_stdout.contains("working_copy_cache"),
        "{human_stdout}"
    );
    assert!(human_stdout.contains("[warn]"), "{human_stdout}");
    assert!(human_stdout.contains("preferences"), "{human_stdout}");
    assert!(human_stdout.contains("git"), "{human_stdout}");

    let json_out = ord.run(["doctor", "--json"]);
    assert_ok(&json_out, "doctor --json on torn journal");
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    assert!(
        json_stdout.contains("\"name\":\"working_copy_cache\",\"status\":\"warn\""),
        "{json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor must not mutate .ord"
    );

    // 2. Corrupt `.ord/wc-state` -> doctor exits 0, reports error check, continues all checks.
    fs::write(&state_path, b"corrupt-wc-state").unwrap();
    let before = snapshot_tree(&ord_dir);
    let human = ord.run(["doctor"]);
    assert_ok(&human, "doctor on corrupt wc-state");
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(
        human_stdout.contains("working_copy_cache"),
        "{human_stdout}"
    );
    assert!(human_stdout.contains("[error]"), "{human_stdout}");
    assert!(
        human_stdout.contains("ord verify --repair"),
        "{human_stdout}"
    );
    assert!(human_stdout.contains("preferences"), "{human_stdout}");
    assert!(human_stdout.contains("git"), "{human_stdout}");

    let json_out = ord.run(["doctor", "--json"]);
    assert_ok(&json_out, "doctor --json on corrupt wc-state");
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    assert!(json_stdout.contains("\"healthy\":false"), "{json_stdout}");
    assert!(
        json_stdout.contains("\"name\":\"working_copy_cache\",\"status\":\"error\""),
        "{json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor must not mutate .ord"
    );

    // 3. Corrupt `.ord/wc-rev` -> doctor exits 0, reports error check, never mutates `.ord`.
    fs::write(&state_path, &orig_state).unwrap();
    fs::write(&journal_path, &orig_journal).unwrap();
    fs::write(&wc_rev_path, b"not-a-valid-rev\n").unwrap();
    let before = snapshot_tree(&ord_dir);
    let json_out = ord.run(["doctor", "--json"]);
    assert_ok(&json_out, "doctor --json on corrupt wc-rev");
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    assert!(json_stdout.contains("\"healthy\":false"), "{json_stdout}");
    assert!(
        json_stdout.contains("\"name\":\"working_copy_cache\",\"status\":\"error\""),
        "{json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor must not mutate .ord"
    );

    // 4. Empty `.ord/checkout-pending` -> doctor exits 0, recommends `ord verify --repair`.
    fs::write(&wc_rev_path, &orig_wc_rev).unwrap();
    fs::write(&checkout_marker_path, b"").unwrap();
    let before = snapshot_tree(&ord_dir);
    let human = ord.run(["doctor"]);
    assert_ok(&human, "doctor on empty checkout-pending");
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(
        human_stdout.contains("ord verify --repair"),
        "{human_stdout}"
    );
    assert!(
        !human_stdout.contains("next: run 'ord status'"),
        "corrupt checkout-pending must not recommend ord status: {human_stdout}"
    );
    let json_out = ord.run(["doctor", "--json"]);
    assert_ok(&json_out, "doctor --json on empty checkout-pending");
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    assert!(json_stdout.contains("\"healthy\":false"), "{json_stdout}");
    assert!(
        json_stdout.contains("\"recovery_command\":\"ord verify --repair\""),
        "{json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor must not mutate .ord"
    );
}

#[test]
fn status_and_save_recover_automatically_from_truncated_journal_and_compact() {
    let ord = OrdHarness::new("torn-journal-auto-recover");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    for i in 0..40 {
        fs::write(
            ord.work().join(format!("file_{i:02}.txt")),
            format!("content {i}\n"),
        )
        .unwrap();
    }
    assert_ok(&ord.run(["save", "-m", "initial"]), "save initial");
    fs::write(ord.work().join("file_00.txt"), b"v2\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "v2"]), "save v2");

    let journal_path = ord.work().join(".ord").join("wc-state.journal");
    assert!(journal_path.exists());
    let orig_journal = fs::read(&journal_path).unwrap();
    fs::write(&journal_path, &orig_journal[..orig_journal.len() - 5]).unwrap();

    // `ord status` recovers automatically without failing and compacts the torn journal.
    assert_ok(&ord.run(["status"]), "status on truncated journal");
    assert!(
        !journal_path.exists(),
        "write-locked status after torn journal must compact and remove .ord/wc-state.journal"
    );

    // Create a fresh journal via a small save, truncate it, and verify `ord save` directly compacts it.
    fs::write(ord.work().join("file_01.txt"), b"v3\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "v3"]), "save v3");
    assert!(journal_path.exists());
    let orig_journal2 = fs::read(&journal_path).unwrap();
    fs::write(&journal_path, &orig_journal2[..orig_journal2.len() - 5]).unwrap();

    fs::write(ord.work().join("file_02.txt"), b"v4 after crash\n").unwrap();
    assert_ok(
        &ord.run(["save", "-m", "v4"]),
        "save after truncated journal",
    );
    assert!(
        !journal_path.exists(),
        "save after torn journal must compact and remove .ord/wc-state.journal"
    );
    assert_ok(&ord.run(["status"]), "status after compaction");
    let doctor_json = ord.run(["doctor", "--json"]);
    assert_ok(&doctor_json, "doctor after compaction");
    let stdout = String::from_utf8(doctor_json.stdout).unwrap();
    assert!(stdout.contains("\"healthy\":true"), "{stdout}");
}

#[test]
fn verify_repair_dry_run_and_yes_repair_corrupt_local_metadata() {
    let ord = OrdHarness::new("verify-repair-local-metadata");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("tracked.txt"), b"v1\n").unwrap();
    fs::write(ord.work().join("unchanged.txt"), b"keep\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save initial");

    // Leave an unsaved edit on disk to ensure repair preserves unsaved work accurately.
    fs::write(ord.work().join("tracked.txt"), b"v2 unsaved\n").unwrap();

    let ord_dir = ord.work().join(".ord");
    fs::write(ord_dir.join("wc-state"), b"corrupt-base").unwrap();
    fs::write(ord_dir.join("wc-rev"), b"not-a-rev\n").unwrap();
    fs::write(ord_dir.join("checkout-pending"), b"").unwrap();

    // Everyday commands fail closed with actionable doctor / verify --repair hint.
    let status_err = ord.run(["status"]);
    assert_eq!(status_err.status.code(), Some(1));
    let stderr = String::from_utf8(status_err.stderr).unwrap();
    assert!(stderr.contains("ord doctor"), "{stderr}");
    assert!(stderr.contains("ord verify --repair"), "{stderr}");

    // `--dry-run` reports damaged local metadata without mutating `.ord`.
    let before = snapshot_tree(&ord_dir);
    let dry = ord.run(["verify", "--repair", "--dry-run"]);
    assert_ok(&dry, "verify --repair --dry-run");
    let dry_stdout = String::from_utf8(dry.stdout).unwrap();
    assert!(dry_stdout.contains(".ord/wc-state"), "{dry_stdout}");
    assert!(dry_stdout.contains(".ord/wc-rev"), "{dry_stdout}");
    assert!(dry_stdout.contains(".ord/checkout-pending"), "{dry_stdout}");
    assert!(dry_stdout.contains("warning:"), "{dry_stdout}");
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "dry-run must not mutate .ord"
    );

    let dry_json = ord.run(["verify", "--repair", "--dry-run", "--json"]);
    assert_ok(&dry_json, "verify --repair --dry-run --json");
    let dry_json_stdout = String::from_utf8(dry_json.stdout).unwrap();
    assert!(
        dry_json_stdout.contains("\"status\":\"repairable_local_metadata\""),
        "{dry_json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "dry-run --json must not mutate .ord"
    );

    // `--yes` backs up `.ord`, repairs all three files, and leaves the repo healthy.
    let repaired = ord.run(["verify", "--repair", "--yes"]);
    assert_ok(&repaired, "verify --repair --yes");
    let rep_stdout = String::from_utf8(repaired.stdout).unwrap();
    let rep_stderr = String::from_utf8(repaired.stderr).unwrap();
    assert!(rep_stdout.contains("backed up .ord to"), "{rep_stdout}");
    assert!(rep_stdout.contains(".ord/wc-rev"), "{rep_stdout}");
    assert!(rep_stdout.contains(".ord/checkout-pending"), "{rep_stdout}");
    assert!(rep_stdout.contains(".ord/wc-state"), "{rep_stdout}");
    assert!(
        rep_stderr.contains("rebuilding .ord/wc-state from scratch"),
        "expected rebuild warning on stderr, got: {rep_stderr}"
    );
    assert!(!ord_dir.join("checkout-pending").exists());
    let has_backup = fs::read_dir(ord.work())
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with(".ord-backup-"));
    assert!(has_backup, "expected timestamped .ord-backup-* directory");

    // Subsequent `ord status`, `ord save`, and `ord doctor` all succeed.
    let status_after = ord.run(["status"]);
    assert_ok(&status_after, "status after repair");
    let status_stdout = String::from_utf8(status_after.stdout).unwrap();
    assert!(status_stdout.contains("tracked.txt"), "{status_stdout}");

    assert_ok(
        &ord.run(["save", "-m", "after repair"]),
        "save after repair",
    );
    let doctor_after = ord.run(["doctor", "--json"]);
    assert_ok(&doctor_after, "doctor after repair");
    let doctor_stdout = String::from_utf8(doctor_after.stdout).unwrap();
    assert!(
        doctor_stdout.contains("\"healthy\":true"),
        "{doctor_stdout}"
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
