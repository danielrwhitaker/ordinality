//! Integration tests for `ord doctor` lock holder diagnostics and self-healing
//! `.ord/lock` recovery in primary and secondary workspaces.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::repo::{LockMode, Repo};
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
fn doctor_does_not_hang_behind_active_writer_lock() {
    let ord = OrdHarness::new("doctor-nonblocking-lock");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    // Hold an exclusive write lock on `.ord/lock` with a command label containing
    // terminal escape bytes, then invoke `ord doctor` and `ord doctor --json`.
    let _write_lock = Repo::open_with_options(
        &ord.work(),
        LockMode::Write,
        None,
        Some("save\x1b[31m--evil"),
    )
    .unwrap();
    let expected_pid = std::process::id();

    let human_out = ord.run(["doctor"]);
    assert_ok(&human_out, "doctor while write lock held");
    let human_stdout = String::from_utf8(human_out.stdout).unwrap();
    assert!(
        human_stdout.contains(&format!("pid {expected_pid}")),
        "expected holder pid in human output:\n{human_stdout}"
    );
    assert!(
        human_stdout.contains("command 'save\\x1b[31m--evil'"),
        "expected escaped holder command in human output:\n{human_stdout}"
    );
    assert!(
        human_stdout.contains("since unix "),
        "expected holder timestamp in human output:\n{human_stdout}"
    );
    assert!(
        !human_stdout.contains('\x1b'),
        "human output must escape control bytes:\n{human_stdout}"
    );
    assert!(
        !human_stdout.contains("next: run 'ord doctor'"),
        "doctor must not emit circular 'next: run ord doctor':\n{human_stdout}"
    );
    assert!(
        !human_stdout.contains("next: run 'wait "),
        "doctor must not wrap advisory prose in next: run '...':\n{human_stdout}"
    );
    assert!(
        human_stdout.contains(&format!("next: wait for pid {expected_pid}")),
        "expected non-circular advisory guidance in human output:\n{human_stdout}"
    );

    let out = ord.run(["doctor", "--json"]);
    assert_ok(&out, "doctor --json while write lock held");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"class\":\"stale_lock_or_root\""),
        "{stdout}"
    );
    assert!(stdout.contains("\".ord/lock\""), "{stdout}");
    assert!(
        stdout.contains(&format!("pid {expected_pid}")),
        "expected holder pid in JSON output:\n{stdout}"
    );
    assert!(
        stdout.contains("command 'save\\\\x1b[31m--evil'"),
        "expected escaped holder command in JSON output:\n{stdout}"
    );
    assert!(
        stdout.contains("since unix "),
        "expected holder timestamp in JSON output:\n{stdout}"
    );
    assert!(
        !stdout.contains("\"recovery_command\":\"ord doctor\""),
        "JSON output must not emit circular recovery_command 'ord doctor':\n{stdout}"
    );
}

#[test]
fn missing_lock_reports_read_only_in_doctor_and_self_heals_in_primary_and_secondary_workspaces() {
    let ord = OrdHarness::new("missing-lock-self-heal");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    let ws2 = ord.work().parent().unwrap().join("ws2");
    assert_ok(
        &ord.run(["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"]),
        "workspace add ws2",
    );

    for (label, ws_root) in [("primary", ord.work()), ("secondary", ws2)] {
        let ws_arg = ws_root.to_str().unwrap();
        let ord_dir = ws_root.join(".ord");
        let lock_path = ord_dir.join("lock");
        fs::remove_file(&lock_path).unwrap();
        assert!(!lock_path.exists());

        let before = snapshot_tree(&ord_dir);
        let doctor_human = ord.run(["-C", ws_arg, "doctor"]);
        assert_ok(
            &doctor_human,
            &format!("doctor in {label} with missing lock"),
        );
        let human_stdout = String::from_utf8(doctor_human.stdout).unwrap();
        assert!(
            human_stdout.contains("repository lock file (.ord/lock) is missing"),
            "{label}: {human_stdout}"
        );
        assert!(
            human_stdout.contains("ord status") && human_stdout.contains("ord verify"),
            "{label}: {human_stdout}"
        );

        let doctor_json = ord.run(["-C", ws_arg, "doctor", "--json"]);
        assert_ok(
            &doctor_json,
            &format!("doctor --json in {label} with missing lock"),
        );
        let json_stdout = String::from_utf8(doctor_json.stdout).unwrap();
        assert!(
            json_stdout.contains("\"class\":\"stale_lock_or_root\"")
                && json_stdout.contains("\".ord/lock\""),
            "{label}: {json_stdout}"
        );

        let after = snapshot_tree(&ord_dir);
        assert_eq!(
            before, after,
            "{label}: ord doctor must modify zero bytes under .ord when .ord/lock is missing"
        );
        assert!(
            !lock_path.exists(),
            "{label}: ord doctor must not recreate .ord/lock"
        );

        // `ord status` recreates `.ord/lock` and exits 0.
        let status_out = ord.run(["-C", ws_arg, "status"]);
        assert_ok(&status_out, &format!("status in {label} with missing lock"));
        assert!(
            lock_path.is_file(),
            "{label}: ord status must recreate .ord/lock"
        );

        // Delete again and verify `ord verify` also recreates `.ord/lock` and exits 0.
        fs::remove_file(&lock_path).unwrap();
        let verify_out = ord.run(["-C", ws_arg, "verify"]);
        assert_ok(&verify_out, &format!("verify in {label} with missing lock"));
        assert!(
            lock_path.is_file(),
            "{label}: ord verify must recreate .ord/lock"
        );

        // Delete again and verify `ord save` also recreates `.ord/lock` and exits 0.
        fs::remove_file(&lock_path).unwrap();
        fs::write(
            ws_root.join(format!("after-missing-lock-{label}.txt")),
            b"saved\n",
        )
        .unwrap();
        let save_out = ord.run(["-C", ws_arg, "save", "-m", &format!("save {label}")]);
        assert_ok(&save_out, &format!("save in {label} with missing lock"));
        assert!(
            lock_path.is_file(),
            "{label}: ord save must recreate .ord/lock"
        );
    }
}
