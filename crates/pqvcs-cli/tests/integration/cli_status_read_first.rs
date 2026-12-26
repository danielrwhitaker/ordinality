//! Integration tests for read-first `ord status` and conditional write-lock upgrade.

use std::fs;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::{text, OrdHarness};

fn open_repo(ord: &OrdHarness, mode: LockMode) -> Repo {
    Repo::open(&ord.work(), mode).unwrap()
}

#[test]
fn clean_saved_and_unsaved_colocated_status_succeed_under_concurrent_read_lock() {
    // 1. Saved colocated repository.
    let saved = OrdHarness::new("status-read-first-saved");
    let init_out = saved.run(["init"]);
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "{}",
        text(&init_out.stderr)
    );
    if !saved.work().join(".git").exists() {
        return;
    }
    fs::write(saved.work().join("tracked.txt"), b"hello\n").unwrap();
    let save_out = saved.run(["save", "-m", "initial"]);
    assert_eq!(
        save_out.status.code(),
        Some(0),
        "{}",
        text(&save_out.stderr)
    );
    std::thread::sleep(std::time::Duration::from_millis(20));
    let warm = saved.run(["status", "--json"]);
    assert_eq!(warm.status.code(), Some(0), "{}", text(&warm.stderr));

    {
        let _read_guard = Repo::open(&saved.work(), LockMode::Read).unwrap();
        let out = saved.run(["status", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert!(
            !saved.work().join(".ord/lock.info").exists(),
            "read-first status on clean saved repo must not create .ord/lock.info"
        );
        let stdout = text(&out.stdout);
        assert!(stdout.contains("\"changes\":[]"), "{stdout}");
        assert!(
            stdout.contains("\"git\":{\"status\":\"active\","),
            "{stdout}"
        );
    }

    // 2. Unsaved colocated repository (init + 1 snapshotted file, never saved).
    let unsaved = OrdHarness::new("status-read-first-unsaved");
    let init_out = unsaved.run(["init"]);
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "{}",
        text(&init_out.stderr)
    );
    fs::write(unsaved.work().join("draft.txt"), b"draft\n").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let snap = unsaved.run(["status", "--json"]);
    assert_eq!(snap.status.code(), Some(0), "{}", text(&snap.stderr));
    std::thread::sleep(std::time::Duration::from_millis(20));
    let warm_unsaved = unsaved.run(["status", "--json"]);
    assert_eq!(
        warm_unsaved.status.code(),
        Some(0),
        "{}",
        text(&warm_unsaved.stderr)
    );

    {
        let _read_guard = Repo::open(&unsaved.work(), LockMode::Read).unwrap();
        let out = unsaved.run(["status", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert!(
            !unsaved.work().join(".ord/lock.info").exists(),
            "read-first status on clean unsaved repo must not create .ord/lock.info"
        );
        let stdout = text(&out.stdout);
        assert!(stdout.contains("\"path\":\"draft.txt\""), "{stdout}");
    }

    // 3. Freshly imported colocated repository (no GIT_EXPORT operation yet).
    let imported = OrdHarness::new("status-read-first-imported");
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["config", "user.name", "Test"][..],
        &["config", "user.email", "test@example.com"][..],
    ] {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(imported.work())
            .status()
            .unwrap();
        assert!(status.success());
    }
    fs::write(imported.work().join("a.txt"), b"from git\n").unwrap();
    for args in [&["add", "a.txt"][..], &["commit", "-q", "-m", "c1"][..]] {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(imported.work())
            .status()
            .unwrap();
        assert!(status.success());
    }
    let init_out = imported.run(["init"]);
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "{}",
        text(&init_out.stderr)
    );
    std::thread::sleep(std::time::Duration::from_millis(20));
    let warm_imported = imported.run(["status", "--json"]);
    assert_eq!(
        warm_imported.status.code(),
        Some(0),
        "{}",
        text(&warm_imported.stderr)
    );

    {
        let _read_guard = Repo::open(&imported.work(), LockMode::Read).unwrap();
        let out = imported.run(["status", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert!(
            !imported.work().join(".ord/lock.info").exists(),
            "read-first status on freshly imported repo must not create .ord/lock.info"
        );
        let stdout = text(&out.stdout);
        assert!(stdout.contains("\"changes\":[]"), "{stdout}");
    }
}

#[test]
fn read_first_status_upgrades_to_write_for_dirty_wc_git_drift_and_torn_oplog() {
    let ord = OrdHarness::new("status-read-first-upgrade");
    let init_out = ord.run(["init"]);
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "{}",
        text(&init_out.stderr)
    );
    if !ord.work().join(".git").exists() {
        return;
    }
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    let save_out = ord.run(["save", "-m", "v1"]);
    assert_eq!(
        save_out.status.code(),
        Some(0),
        "{}",
        text(&save_out.stderr)
    );

    // 1. Dirty working copy triggers upgrade and records a SNAPSHOT op.
    let ops_before = {
        let repo = open_repo(&ord, LockMode::Read);
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops().len()
    };
    fs::write(ord.work().join("file.txt"), b"v2\n").unwrap();
    let dirty_out = ord.run(["status", "--json"]);
    assert_eq!(
        dirty_out.status.code(),
        Some(0),
        "{}",
        text(&dirty_out.stderr)
    );
    let dirty_stdout = text(&dirty_out.stdout);
    assert!(
        dirty_stdout.contains("{\"path\":\"file.txt\",\"kind\":\"modified\""),
        "{dirty_stdout}"
    );
    let ops_after_dirty = {
        let repo = open_repo(&ord, LockMode::Read);
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops().len()
    };
    assert!(
        ops_after_dirty > ops_before,
        "dirty working copy must upgrade and record a snapshot operation"
    );

    // 2. External Git commit triggers upgrade and records a GIT_IMPORT op.
    let git_commit = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "external",
        ])
        .current_dir(ord.work())
        .status()
        .unwrap();
    assert!(git_commit.success());
    let drift_out = ord.run(["status", "--json"]);
    assert_eq!(
        drift_out.status.code(),
        Some(0),
        "{}",
        text(&drift_out.stderr)
    );
    let ops_after_drift = {
        let repo = open_repo(&ord, LockMode::Read);
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops().len()
    };
    assert!(
        ops_after_drift > ops_after_dirty,
        "external Git commit must upgrade and record a git import operation"
    );

    // 3. Torn oplog tail triggers upgrade, moves tail to sidecar, and reports warning.
    let oplog_path = ord.work().join(".ord/oplog");
    let mut oplog_bytes = fs::read(&oplog_path).unwrap();
    oplog_bytes.extend_from_slice(&[0xff, 0x00, 0x11, 0x22]);
    fs::write(&oplog_path, &oplog_bytes).unwrap();
    let torn_out = ord.run(["status", "--json"]);
    assert_eq!(
        torn_out.status.code(),
        Some(0),
        "{}",
        text(&torn_out.stderr)
    );
    let torn_stdout = text(&torn_out.stdout);
    assert!(
        torn_stdout.contains("discarded 4 bytes of an unacknowledged operation log tail"),
        "{torn_stdout}"
    );
}
