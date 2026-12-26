//! Integration tests for read-first `ord status` and conditional write-lock upgrade.

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::state::WcState;
use pqvcs_cli_test_support::{text, OrdHarness};

fn open_repo(ord: &OrdHarness, mode: LockMode) -> Repo {
    Repo::open(&ord.work(), mode).unwrap()
}

fn remove_lock_info_if_present(ord: &OrdHarness) {
    let path = ord.work().join(".ord/lock.info");
    if let Err(err) = fs::remove_file(&path) {
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{path:?}: {err}");
    }
}

fn backdate_past_fast_path_margin(path: &Path) {
    // Backdate past FAST_PATH_MARGIN_NS (2 s) so `wc-state` records are already
    // fresh on Windows and coarse-timestamp filesystems, not just Unix
    // sub-second fingerprints (`FINGERPRINT_FAST_PATH_MARGIN_NS` = 1 ms).
    let old = SystemTime::now() - Duration::from_secs(10);
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(old)
        .unwrap();
    // `set_modified` updates `ctime` to now on Unix; wait past
    // `FINGERPRINT_FAST_PATH_MARGIN_NS` (1 ms) so the subsequent command records
    // a settled `wc-state` entry.
    std::thread::sleep(Duration::from_millis(5));
}

fn assert_wc_state_fresh_cross_platform(ord: &OrdHarness, path: &[u8]) {
    let repo = open_repo(ord, LockMode::Read);
    let state = WcState::load(&repo).unwrap();
    let rec = state.records.get(path).expect("wc-state record must exist");
    assert!(
        state.is_fresh(rec, rec.size, rec.mtime_ns, rec.fingerprint),
        "wc-state record must be fresh under native fingerprint"
    );
    assert!(
        WcState::is_fresh_at(state.written_ms, rec, rec.size, rec.mtime_ns, None),
        "wc-state record must be fresh under FAST_PATH_MARGIN_NS (Windows fallback)"
    );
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
    let tracked = saved.work().join("tracked.txt");
    fs::write(&tracked, b"hello\n").unwrap();
    backdate_past_fast_path_margin(&tracked);
    let save_out = saved.run(["save", "-m", "initial"]);
    assert_eq!(
        save_out.status.code(),
        Some(0),
        "{}",
        text(&save_out.stderr)
    );
    let warm = saved.run(["status", "--json"]);
    assert_eq!(warm.status.code(), Some(0), "{}", text(&warm.stderr));
    assert_wc_state_fresh_cross_platform(&saved, b"tracked.txt");

    remove_lock_info_if_present(&saved);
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
    let draft = unsaved.work().join("draft.txt");
    fs::write(&draft, b"draft\n").unwrap();
    backdate_past_fast_path_margin(&draft);
    let snap = unsaved.run(["status", "--json"]);
    assert_eq!(snap.status.code(), Some(0), "{}", text(&snap.stderr));
    let warm_unsaved = unsaved.run(["status", "--json"]);
    assert_eq!(
        warm_unsaved.status.code(),
        Some(0),
        "{}",
        text(&warm_unsaved.stderr)
    );
    assert_wc_state_fresh_cross_platform(&unsaved, b"draft.txt");

    remove_lock_info_if_present(&unsaved);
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
    let imported_file = imported.work().join("a.txt");
    fs::write(&imported_file, b"from git\n").unwrap();
    for args in [&["add", "a.txt"][..], &["commit", "-q", "-m", "c1"][..]] {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(imported.work())
            .status()
            .unwrap();
        assert!(status.success());
    }
    backdate_past_fast_path_margin(&imported_file);
    let init_out = imported.run(["init"]);
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "{}",
        text(&init_out.stderr)
    );
    let warm_imported = imported.run(["status", "--json"]);
    assert_eq!(
        warm_imported.status.code(),
        Some(0),
        "{}",
        text(&warm_imported.stderr)
    );
    assert_wc_state_fresh_cross_platform(&imported, b"a.txt");

    remove_lock_info_if_present(&imported);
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

#[test]
fn read_first_status_upgrades_to_refresh_missing_config_cache() {
    let ord = OrdHarness::new("status-read-first-config-cache");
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
    let tracked = ord.work().join("tracked.txt");
    fs::write(&tracked, b"hello\n").unwrap();
    backdate_past_fast_path_margin(&tracked);
    let save_out = ord.run(["save", "-m", "initial"]);
    assert_eq!(
        save_out.status.code(),
        Some(0),
        "{}",
        text(&save_out.stderr)
    );
    let warm = ord.run(["status", "--json"]);
    assert_eq!(warm.status.code(), Some(0), "{}", text(&warm.stderr));
    assert_wc_state_fresh_cross_platform(&ord, b"tracked.txt");

    // Removing config-cache on an otherwise clean repo must trigger a write
    // upgrade so `.ord/git/config-cache` is rebuilt for subsequent read-first runs.
    let cache_path = ord.work().join(".ord/git/config-cache");
    assert!(cache_path.is_file(), "config-cache must exist after warm");
    fs::remove_file(&cache_path).unwrap();

    let rebuild = ord.run(["status", "--json"]);
    assert_eq!(rebuild.status.code(), Some(0), "{}", text(&rebuild.stderr));
    assert!(
        cache_path.is_file(),
        "ord status must upgrade to rebuild missing .ord/git/config-cache"
    );

    // Subsequent status succeeds under a concurrent LockMode::Read.
    remove_lock_info_if_present(&ord);
    let _read_guard = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let out = ord.run(["status", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        !ord.work().join(".ord/lock.info").exists(),
        "read-first status after config-cache refresh must not create .ord/lock.info"
    );
}
