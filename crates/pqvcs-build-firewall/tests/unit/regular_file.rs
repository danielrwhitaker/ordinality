use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::symlink;
use std::process::Command;

use pqvcs_build_firewall::regular_file::{open_no_follow, OpenOutcome};

#[cfg(target_os = "linux")]
fn assert_cloexec_set(file: &std::fs::File) {
    const O_CLOEXEC: u32 = 0o2_000_000;
    let fd = file.as_raw_fd();
    let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))
        .expect("read /proc/self/fdinfo for opened file");
    let flags_line = fdinfo
        .lines()
        .find(|line| line.starts_with("flags:"))
        .expect("flags line in /proc/self/fdinfo");
    let flags_octal = flags_line.trim_start_matches("flags:").trim();
    let flags =
        u32::from_str_radix(flags_octal, 8).expect("parse octal flags from /proc/self/fdinfo");
    assert_ne!(
        flags & O_CLOEXEC,
        0,
        "expected O_CLOEXEC to be set on opened file (flags=0o{flags:o})"
    );
}

#[cfg(not(target_os = "linux"))]
fn assert_cloexec_set(file: &std::fs::File) {
    let fd = file.as_raw_fd();
    let status = Command::new("sh")
        .args(["-c", &format!("test ! -e /dev/fd/{fd}")])
        .status()
        .expect("spawn child shell to verify O_CLOEXEC");
    assert!(
        status.success(),
        "expected fd {fd} to be closed on exec in child process"
    );
}

#[test]
fn open_no_follow_sets_cloexec_and_rejects_symlink_fifo_and_dir() {
    let dir = std::env::temp_dir().join(format!("pqvcs-regular-file-unit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");

    let regular = dir.join("regular.txt");
    fs::write(&regular, b"ok").expect("write regular file");

    let opened = match open_no_follow(&regular).expect("open regular file") {
        OpenOutcome::File(file) => file,
        OpenOutcome::Symlink => panic!("expected regular file, got symlink"),
    };
    assert_cloexec_set(&opened);
    drop(opened);

    let link = dir.join("link.txt");
    symlink(&regular, &link).expect("create symlink");
    assert!(matches!(
        open_no_follow(&link).expect("open symlink"),
        OpenOutcome::Symlink
    ));

    let fifo = dir.join("input.fifo");
    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("invoke mkfifo");
    assert!(mkfifo_status.success(), "mkfifo failed");
    let fifo_err = open_no_follow(&fifo).expect_err("FIFO must be rejected");
    assert_eq!(fifo_err.kind(), io::ErrorKind::InvalidInput);

    let dir_err = open_no_follow(&dir).expect_err("directory must be rejected");
    assert_eq!(dir_err.kind(), io::ErrorKind::InvalidInput);

    let _ = fs::remove_dir_all(&dir);
}
