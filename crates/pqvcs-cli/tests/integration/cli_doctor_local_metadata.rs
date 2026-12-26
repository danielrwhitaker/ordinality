//! Integration tests for torn `.ord/wc-state.journal` recovery, read-only
//! `ord doctor` diagnostics on corrupt local working-copy metadata, and
//! `ord verify --repair` local metadata repair.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_test_support::OrdHarness;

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

    // 2. Corrupt `.ord/wc-state` -> doctor exits 1 with empty stderr, reports error check, continues all checks.
    fs::write(&state_path, b"corrupt-wc-state").unwrap();
    let before = snapshot_tree(&ord_dir);
    let human = ord.run(["doctor"]);
    assert_eq!(
        human.status.code(),
        Some(1),
        "expected exit 1 on corrupt wc-state"
    );
    assert!(
        human.stderr.is_empty(),
        "expected empty stderr on doctor exit 1, got: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(human_stdout.contains("doctor: unhealthy"), "{human_stdout}");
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
    assert_eq!(
        json_out.status.code(),
        Some(1),
        "expected exit 1 on doctor --json with corrupt wc-state"
    );
    assert!(json_out.stderr.is_empty());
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

    // 3. Corrupt `.ord/wc-rev` -> doctor exits 1 with empty stderr, reports error check, never mutates `.ord`.
    fs::write(&state_path, &orig_state).unwrap();
    fs::write(&journal_path, &orig_journal).unwrap();
    fs::write(&wc_rev_path, b"not-a-valid-rev\n").unwrap();
    let before = snapshot_tree(&ord_dir);
    let json_out = ord.run(["doctor", "--json"]);
    assert_eq!(
        json_out.status.code(),
        Some(1),
        "expected exit 1 on doctor --json with corrupt wc-rev"
    );
    assert!(json_out.stderr.is_empty());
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

    // 4. Empty `.ord/checkout-pending` -> doctor exits 1 with empty stderr, recommends `ord verify --repair`.
    fs::write(&wc_rev_path, &orig_wc_rev).unwrap();
    fs::write(&checkout_marker_path, b"").unwrap();
    let before = snapshot_tree(&ord_dir);
    let human = ord.run(["doctor"]);
    assert_eq!(
        human.status.code(),
        Some(1),
        "expected exit 1 on empty checkout-pending"
    );
    assert!(human.stderr.is_empty());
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
    assert_eq!(
        json_out.status.code(),
        Some(1),
        "expected exit 1 on doctor --json with empty checkout-pending"
    );
    assert!(json_out.stderr.is_empty());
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
