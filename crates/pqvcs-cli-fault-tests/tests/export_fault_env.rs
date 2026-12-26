//! The `ORD_TEST_FAULT` process faults Experiment 2 uses to stop a real `ord`
//! binary at an export point (built only with `fault-injection`).

use std::fs;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_git::git::sync::fault::process::{parse, Action};
use pqvcs_cli_git::git::sync::fault::Point;

use crate::common::{
    git, git_ok, git_text, init_git, ok, ord_command, ord_ok, shared_keys, OrdHarness, RepoTemplate,
};

const FAULT_EXIT: i32 = 86;
const MARKER: &str = ".ord/git/export-pending";
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);

static COLOCATED: OnceLock<RepoTemplate> = OnceLock::new();

fn colocated(name: &str) -> OrdHarness {
    COLOCATED
        .get_or_init(|| {
            RepoTemplate::sharing_keys("export-fault-env-template", shared_keys(), |ord| {
                init_git(ord, "false");
                ok(ord_command(ord, &["init"]));
                fs::write(ord.work().join("note.txt"), "first\n").unwrap();
                ok(ord_command(ord, &["save", "-m", "first"]));
            })
        })
        .instantiate(name)
}

fn faulted(ord: &OrdHarness, spec: &str, args: &[&str]) -> Command {
    let mut command = ord_command(ord, args);
    command
        .env("ORD_TEST_FAULT", spec)
        .env("ORD_TEST_FAULT_DIR", ord.dir());
    command
}

fn recover(ord: &OrdHarness) {
    ok(ord_command(ord, &["git", "sync"]));
    assert!(!ord.work().join(MARKER).exists());
    git_ok(ord, &["fsck", "--strict"]);
    ord_ok(ord, &["verify"]);
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (_, report) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(
        report.unrecovered_tail_bytes, 0,
        "unexpected unrecovered operation log tail"
    );
}

fn assert_exited_at(ord: &OrdHarness, out: &Output, point: &str) {
    assert_eq!(out.status.code(), Some(FAULT_EXIT), "{out:?}");
    assert!(ord.dir().join(format!("{point}.reached")).is_file());
    assert!(
        ord.work().join(MARKER).is_file(),
        "the export was not interrupted"
    );
}

#[test]
fn index_done_exits_after_the_replacement_index_is_installed() {
    let ord = colocated("export-fault-env-index-done");
    fs::write(ord.work().join("fault.txt"), "fault\n").unwrap();
    let out = faulted(&ord, "index-done", &["save", "-m", "fault"])
        .output()
        .unwrap();
    assert_exited_at(&ord, &out, "index-done");
    assert!(git(&ord, ["ls-files", "--error-unmatch", "fault.txt"])
        .status
        .success());
    assert_eq!(
        git_text(&ord, &["write-tree"]),
        git_text(&ord, &["rev-parse", "HEAD^{tree}"])
    );
    recover(&ord);
}

#[test]
fn head_written_exits_after_undoing_a_git_head_move() {
    let ord = colocated("export-fault-env-head-written");
    fs::write(ord.work().join("note2.txt"), "second\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "second"]));
    git_ok(&ord, &["checkout", "-q", "-b", "fault-feature", "HEAD~1"]);
    ok(ord_command(&ord, &["git", "sync"]));

    // Undoing the import of that Git-side HEAD move exports a return to main.
    // An ordinary save on fault-feature now moves fault-feature itself, so it
    // no longer exercises the HEAD write.
    let out = faulted(&ord, "head-written", &["undo"]).output().unwrap();
    assert_exited_at(&ord, &out, "head-written");
    assert_eq!(git_text(&ord, &["symbolic-ref", "HEAD"]), "refs/heads/main");
    recover(&ord);
}

#[test]
fn head_written_exits_after_undoing_a_git_head_move_with_autocrlf() {
    let ord = OrdHarness::shared("export-fault-env-head-written-autocrlf");
    init_git(&ord, "true");
    ok(ord_command(&ord, &["init"]));
    fs::write(ord.work().join("note.txt"), "first\n").unwrap();
    fs::write(ord.work().join("stable.txt"), "stable\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "first"]));
    fs::write(ord.work().join("note.txt"), "first\nsecond\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "second"]));
    git_ok(&ord, &["checkout", "-q", "-b", "fault-feature", "HEAD~1"]);
    ok(ord_command(&ord, &["git", "sync"]));

    // With Git's Windows Installer default conversion on, importing the HEAD
    // move must record the bytes Git checked out for note.txt without
    // converting unchanged stable.txt. Otherwise the following working-copy
    // snapshot shadows the import and undo never exercises the HEAD write.
    let out = faulted(&ord, "head-written", &["undo"]).output().unwrap();
    assert_exited_at(&ord, &out, "head-written");
    assert_eq!(git_text(&ord, &["symbolic-ref", "HEAD"]), "refs/heads/main");
    recover(&ord);
}

fn is_pid_seq_tmp(rest: &str) -> bool {
    let Some(core) = rest.strip_suffix(".tmp") else {
        return false;
    };
    let is_decimal = |part: Option<&str>| {
        part.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    let mut parts = core.split('.');
    is_decimal(parts.next()) && is_decimal(parts.next()) && parts.next().is_none()
}

fn matching_index_temps(ord: &OrdHarness, index_prefix: &str, lock_prefix: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(ord.work().join(".git"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| {
            if let Some(rest) = name.strip_prefix(index_prefix) {
                return is_pid_seq_tmp(rest.strip_suffix(".lock").unwrap_or(rest));
            }
            if let Some(rest) = name.strip_prefix(lock_prefix) {
                return is_pid_seq_tmp(rest);
            }
            false
        })
        .collect();
    names.sort();
    names
}

fn ord_index_temps(ord: &OrdHarness) -> Vec<String> {
    matching_index_temps(ord, "ord-index.", "ord-index-lock.")
}

fn legacy_sor_index_temps(ord: &OrdHarness) -> Vec<String> {
    matching_index_temps(ord, "sor-index.", "sor-index-lock.")
}

fn assert_interrupted_index_recovery(ord: &OrdHarness, point: &str, expect_temps: bool) {
    fs::write(ord.work().join("fault.txt"), format!("fault at {point}\n")).unwrap();
    let out = faulted(ord, point, &["save", "-m", "fault"])
        .output()
        .unwrap();
    assert_exited_at(ord, &out, point);

    let lock = ord.work().join(".git/index.lock");
    if point == "index-replacement-staged" {
        assert!(!lock.exists(), "the index lock exists before acquisition");
    } else {
        assert!(
            fs::read(&lock)
                .unwrap_or_else(|_| panic!("owned index lock missing after {point}"))
                .starts_with(b"ord-index-lock/v1\n"),
            "the interrupted index lock is not bridge-owned"
        );
    }
    let temps = ord_index_temps(ord);
    assert_eq!(
        !temps.is_empty(),
        expect_temps,
        "temporary ord-index files after {point}: {temps:?}"
    );
    assert_eq!(
        legacy_sor_index_temps(ord),
        Vec::<String>::new(),
        "new binary must not create legacy sor-index temporary files after {point}"
    );

    // Seed leftover legacy sor-index* files and user decoys to verify that
    // recovery removes both current ord-index* and orphaned sor-index* files
    // without touching user-owned decoys.
    let git_dir = ord.work().join(".git");
    let legacy = [
        "sor-index.999999.0.tmp",
        "sor-index.999999.0.tmp.lock",
        "sor-index-lock.999999.0.tmp",
    ];
    for name in legacy {
        fs::write(git_dir.join(name), b"legacy interrupted").unwrap();
    }
    let decoys = [
        "ord-index-notes",
        "sor-index-notes",
        "ord-index.backup.tmp",
        "sor-index.backup.tmp",
    ];
    for name in decoys {
        fs::write(git_dir.join(name), b"user decoy").unwrap();
    }

    recover(ord);
    assert!(
        !lock.exists(),
        "bridge-owned index.lock survived recovery at {point}"
    );
    assert_eq!(
        ord_index_temps(ord),
        Vec::<String>::new(),
        "temporary ord-index files survived recovery at {point}"
    );
    assert_eq!(
        legacy_sor_index_temps(ord),
        Vec::<String>::new(),
        "legacy sor-index files survived recovery at {point}"
    );
    for name in decoys {
        assert_eq!(
            fs::read(git_dir.join(name)).unwrap(),
            b"user decoy",
            "user decoy {name} was modified or removed during recovery at {point}"
        );
    }
}

#[test]
fn index_replacement_staged_exit_leaves_only_recoverable_temp_files() {
    let ord = colocated("export-fault-env-index-staged");
    assert_interrupted_index_recovery(&ord, "index-replacement-staged", true);
}

#[test]
fn index_lock_acquired_exit_leaves_owned_lock_and_recovery_removes_it() {
    let ord = colocated("export-fault-env-index-lock");
    assert_interrupted_index_recovery(&ord, "index-lock-acquired", true);
}

#[test]
fn index_renamed_exit_leaves_owned_lock_after_installing_the_index() {
    let ord = colocated("export-fault-env-index-renamed");
    assert_interrupted_index_recovery(&ord, "index-renamed", false);
    assert!(git(&ord, ["ls-files", "--error-unmatch", "fault.txt"])
        .status
        .success());
}

#[test]
fn pause_waits_at_the_point_until_released() {
    let ord = colocated("export-fault-env-pause");
    fs::write(ord.work().join("paused.txt"), "paused\n").unwrap();
    let mut child = faulted(&ord, "marker-written:pause", &["save", "-m", "paused"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let reached = ord.dir().join("marker-written.reached");
    let start = Instant::now();
    while !reached.exists() {
        assert!(child.try_wait().unwrap().is_none(), "ord exited early");
        assert!(start.elapsed() < CHILD_TIMEOUT, "never reached the marker");
        thread::sleep(Duration::from_millis(10));
    }
    assert!(ord.work().join(MARKER).is_file());
    thread::sleep(Duration::from_millis(100));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the pause did not hold"
    );
    fs::write(ord.dir().join("marker-written.release"), "").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!ord.work().join(MARKER).exists());
}

#[test]
fn an_unknown_point_fails_instead_of_running_unfaulted() {
    let ord = colocated("export-fault-env-unknown");
    fs::write(ord.work().join("fault.txt"), "fault\n").unwrap();
    let out = faulted(&ord, "index-finished", &["save", "-m", "fault"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert_ne!(out.status.code(), Some(FAULT_EXIT));
    assert!(String::from_utf8_lossy(&out.stderr).contains("ORD_TEST_FAULT"));
    recover(&ord);
}

#[test]
fn export_fault_env_specs_parse() {
    assert_eq!(parse("index-done"), Some((Point::IndexDone, Action::Exit)));
    assert_eq!(
        parse("head-written:exit"),
        Some((Point::HeadWritten, Action::Exit))
    );
    assert_eq!(
        parse("marker-written:pause"),
        Some((Point::MarkerWritten, Action::Pause))
    );
    assert_eq!(parse("index-done:later"), None);
    assert_eq!(parse("checkout"), None);
    assert_eq!(parse(""), None);
}

#[test]
fn export_fault_env_names_round_trip() {
    for point in [
        Point::MarkerWritten,
        Point::BeforeRefsTransaction,
        Point::BeforeRefsBarrier,
        Point::RefsWritten,
        Point::BeforeHeadBarrier,
        Point::HeadWritten,
        Point::RescueRecorded,
        Point::IndexCaptured,
        Point::IndexReplacementStaged,
        Point::IndexLockAcquired,
        Point::IndexRenamed,
        Point::IndexDone,
        Point::OperationRecorded,
    ] {
        assert_eq!(Point::from_name(point.name()), Some(point));
    }
}
