//! Regression tests for bounded, non-blocking regular-file reads across
//! `compare-builds`, `check_workspace`, and `attest_locked_graph`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use pqvcs_build_firewall::{check_workspace, regular_file, FirewallError};

fn tempdir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-bounded-reads-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}

fn firewall_bin() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-build-firewall")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-build-firewall"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-build-firewall")))
}

fn create_sized_file(path: &Path, len: u64) {
    let file = File::create(path).unwrap();
    file.set_len(len).unwrap();
}

#[test]
fn regular_file_helper_enforces_exact_and_over_limit_caps() {
    let dir = tempdir("helper-caps");
    let exact = dir.join("exact.txt");
    let over = dir.join("over.txt");
    fs::write(&exact, b"0123456789abcdef").unwrap();
    fs::write(&over, b"0123456789abcdef0").unwrap();

    let text = regular_file::read_to_string_bounded(&exact, 16).unwrap();
    assert_eq!(text, "0123456789abcdef");

    let error = regular_file::read_to_string_bounded(&over, 16).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error.to_string().contains("maximum allowed size"),
        "unexpected error: {error}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn regular_file_helper_rejects_fifo_and_symlinks_without_blocking() {
    use std::os::unix::fs::symlink;

    let dir = tempdir("helper-unix");
    let fifo = dir.join("input.fifo");
    mkfifo(&fifo);

    let error = regular_file::read_to_string_bounded(&fifo, 1024).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    let target = dir.join("target.txt");
    fs::write(&target, b"hello").unwrap();
    let link = dir.join("link.txt");
    symlink(&target, &link).unwrap();

    assert!(matches!(
        regular_file::open_no_follow(&link).unwrap(),
        regular_file::OpenOutcome::Symlink
    ));
    let link_error = regular_file::read_to_string_bounded(&link, 1024).unwrap_err();
    assert_eq!(link_error.kind(), io::ErrorKind::InvalidInput);

    let dir_error = regular_file::open_no_follow(&dir).unwrap_err();
    assert_eq!(dir_error.kind(), io::ErrorKind::InvalidInput);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn compare_builds_cli_rejects_fifo_and_symlink_immediately() {
    use std::os::unix::fs::symlink;

    let dir = tempdir("cli-fifo");
    let fifo = dir.join("record-a.fifo");
    mkfifo(&fifo);
    let record_b = dir.join("record-b.txt");
    fs::write(&record_b, "marker=inert\n").unwrap();

    let bin = firewall_bin();
    let output = Command::new(&bin)
        .args(["compare-builds"])
        .arg(&fifo)
        .arg(&record_b)
        .output()
        .expect("run pqvcs-build-firewall compare-builds");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("reproducibility: REFUSED"),
        "unexpected stderr: {stderr}"
    );

    let link = dir.join("record-link.txt");
    symlink(&record_b, &link).unwrap();
    let link_output = Command::new(&bin)
        .args(["compare-builds"])
        .arg(&link)
        .arg(&record_b)
        .output()
        .expect("run pqvcs-build-firewall compare-builds on symlink");
    assert!(!link_output.status.success());
    let link_stderr = String::from_utf8_lossy(&link_output.stderr);
    assert!(
        link_stderr.contains("reproducibility: REFUSED"),
        "unexpected stderr: {link_stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compare_builds_cli_rejects_oversized_record() {
    let dir = tempdir("cli-oversized");
    let record_a = dir.join("record-a.txt");
    let record_b = dir.join("record-b.txt");
    create_sized_file(&record_a, regular_file::MAX_BUILD_RECORD_BYTES + 1);
    fs::write(&record_b, "marker=inert\n").unwrap();

    let bin = firewall_bin();
    let output = Command::new(&bin)
        .args(["compare-builds"])
        .arg(&record_a)
        .arg(&record_b)
        .output()
        .expect("run pqvcs-build-firewall compare-builds");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("maximum allowed size"),
        "unexpected stderr: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn check_workspace_rejects_fifo_and_symlink_manifest_without_blocking() {
    use std::os::unix::fs::symlink;

    let dir = tempdir("ws-fifo");
    let fifo = dir.join("Cargo.toml");
    mkfifo(&fifo);

    let error = check_workspace(&dir).unwrap_err();
    match error {
        FirewallError::Io { source, .. } => {
            assert_eq!(source.kind(), io::ErrorKind::InvalidInput);
        }
        other => panic!("expected FirewallError::Io, got {other:?}"),
    }

    let link_dir = tempdir("ws-symlink");
    let real_manifest = link_dir.join("real.toml");
    fs::write(&real_manifest, "[workspace]\n").unwrap();
    symlink(&real_manifest, link_dir.join("Cargo.toml")).unwrap();

    let link_error = check_workspace(&link_dir).unwrap_err();
    match link_error {
        FirewallError::Io { source, .. } => {
            assert_eq!(source.kind(), io::ErrorKind::InvalidInput);
        }
        other => panic!("expected FirewallError::Io, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&link_dir);
}

#[test]
fn check_workspace_rejects_oversized_manifest() {
    let dir = tempdir("ws-oversized");
    create_sized_file(
        &dir.join("Cargo.toml"),
        regular_file::MAX_MANIFEST_BYTES + 1,
    );

    let error = check_workspace(&dir).unwrap_err();
    match error {
        FirewallError::Io { source, .. } => {
            assert_eq!(source.kind(), io::ErrorKind::InvalidData);
            assert!(
                source.to_string().contains("maximum allowed size"),
                "unexpected error: {source}"
            );
        }
        other => panic!("expected FirewallError::Io, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "provenance")]
mod provenance_bounded_reads {
    use super::*;
    use pqvcs_build_firewall::{
        attest_locked_graph, qualify_locked_graph, LockedGraphPermit, ProvenanceRefusal,
    };

    const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
    const AWS_RS: &str = "1.19.0";
    const AWS_SYS: &str = "0.47.0";

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
        digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn minimal_fixture() -> (String, String, LockedGraphPermit) {
        let aws_rs_sha = sha256_hex(b"aws-lc-rs-archive");
        let aws_sys_sha = sha256_hex(b"aws-lc-sys-archive");

        let lock = format!(
            "version = 4\n\
             \n[[package]]\nname = \"pqvcs-root\"\nversion = \"0.1.0\"\n\
             \n[[package]]\nname = \"aws-lc-rs\"\nversion = \"{AWS_RS}\"\nsource = \"{REGISTRY}\"\nchecksum = \"{aws_rs_sha}\"\n\
             \n[[package]]\nname = \"aws-lc-sys\"\nversion = \"{AWS_SYS}\"\nsource = \"{REGISTRY}\"\nchecksum = \"{aws_sys_sha}\"\n"
        );
        let policy = format!(
            "schema_version = 1\n\
             registry = \"{REGISTRY}\"\n\
             approved_licenses = [\"Apache-2.0\"]\n\
             secondary_crypto = [\"sha2\"]\n\
             \n[[crypto_provider]]\nname = \"aws-lc-rs\"\nversion = \"{AWS_RS}\"\n\
             \n[[crypto_provider]]\nname = \"aws-lc-sys\"\nversion = \"{AWS_SYS}\"\n\
             \n[[package]]\nname = \"pqvcs-root\"\nversion = \"0.1.0\"\nkind = \"workspace\"\nlicense = \"Apache-2.0\"\nfeatures = []\n\
             \n[[package]]\nname = \"aws-lc-rs\"\nversion = \"{AWS_RS}\"\nkind = \"registry\"\nchecksum = \"{aws_rs_sha}\"\nlicense = \"Apache-2.0\"\nfeatures = []\n\
             \n[[package]]\nname = \"aws-lc-sys\"\nversion = \"{AWS_SYS}\"\nkind = \"registry\"\nchecksum = \"{aws_sys_sha}\"\nlicense = \"Apache-2.0\"\nfeatures = []\n"
        );
        let metadata = format!(
            "{{\"packages\":[\
              {{\"name\":\"pqvcs-root\",\"version\":\"0.1.0\",\"id\":\"path+file:///workspace/crates/pqvcs-root#0.1.0\",\"license\":\"Apache-2.0\",\"source\":null,\"dependencies\":[],\"features\":{{}},\"manifest_path\":\"/workspace/crates/pqvcs-root/Cargo.toml\"}},\
              {{\"name\":\"aws-lc-rs\",\"version\":\"{AWS_RS}\",\"id\":\"{REGISTRY}#aws-lc-rs@{AWS_RS}\",\"license\":\"Apache-2.0\",\"source\":\"{REGISTRY}\",\"dependencies\":[],\"features\":{{}},\"manifest_path\":\"/workspace/crates/aws-lc-rs/Cargo.toml\"}},\
              {{\"name\":\"aws-lc-sys\",\"version\":\"{AWS_SYS}\",\"id\":\"{REGISTRY}#aws-lc-sys@{AWS_SYS}\",\"license\":\"Apache-2.0\",\"source\":\"{REGISTRY}\",\"dependencies\":[],\"features\":{{}},\"manifest_path\":\"/workspace/crates/aws-lc-sys/Cargo.toml\"}}\
            ],\"workspace_members\":[\"path+file:///workspace/crates/pqvcs-root#0.1.0\"],\"resolve\":{{\"nodes\":[\
              {{\"id\":\"path+file:///workspace/crates/pqvcs-root#0.1.0\",\"deps\":[],\"features\":[]}},\
              {{\"id\":\"{REGISTRY}#aws-lc-rs@{AWS_RS}\",\"deps\":[],\"features\":[]}},\
              {{\"id\":\"{REGISTRY}#aws-lc-sys@{AWS_SYS}\",\"deps\":[],\"features\":[]}}\
            ]}}}}"
        );
        let deny = "[advisories]\nversion = 2\nyanked = \"deny\"\nunmaintained = \"all\"\nunsound = \"all\"\n\n[licenses]\nallow = [\"Apache-2.0\"]\n\n[graph]\nall-features = true\n";
        let report = qualify_locked_graph(&lock, &metadata, &policy, deny).unwrap();
        (lock, policy, report.permit())
    }

    fn write_workspace_inputs(root: &Path, lock: &str, policy: &str) {
        fs::create_dir_all(root.join("supply-chain")).unwrap();
        fs::write(root.join("Cargo.lock"), lock).unwrap();
        fs::write(
            root.join("supply-chain").join("approved-graph.toml"),
            policy,
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn attest_locked_graph_rejects_fifo_input_and_fifo_or_symlink_archive() {
        use std::os::unix::fs::symlink;

        let (lock, policy, permit) = minimal_fixture();

        // 1. FIFO at Cargo.lock
        let root_fifo = tempdir("prov-lock-fifo");
        let sources_empty = root_fifo.join("sources");
        fs::create_dir_all(root_fifo.join("supply-chain")).unwrap();
        fs::create_dir_all(&sources_empty).unwrap();
        mkfifo(&root_fifo.join("Cargo.lock"));
        fs::write(
            root_fifo.join("supply-chain").join("approved-graph.toml"),
            &policy,
        )
        .unwrap();

        let lock_err = attest_locked_graph(&root_fifo, &sources_empty, &permit).unwrap_err();
        assert!(matches!(
            lock_err,
            ProvenanceRefusal::Input {
                input: "Cargo.lock",
                ..
            }
        ));
        let _ = fs::remove_dir_all(&root_fifo);

        // 2. FIFO at archive path
        let root_arc_fifo = tempdir("prov-archive-fifo");
        let sources_fifo = root_arc_fifo.join("sources");
        fs::create_dir_all(&sources_fifo).unwrap();
        write_workspace_inputs(&root_arc_fifo, &lock, &policy);
        mkfifo(&sources_fifo.join(format!("aws-lc-rs-{AWS_RS}.crate")));
        fs::write(
            sources_fifo.join(format!("aws-lc-sys-{AWS_SYS}.crate")),
            b"aws-lc-sys-archive",
        )
        .unwrap();

        let fifo_err = attest_locked_graph(&root_arc_fifo, &sources_fifo, &permit).unwrap_err();
        assert!(matches!(
            fifo_err,
            ProvenanceRefusal::UnreadableSource { ref name, .. } if name == "aws-lc-rs"
        ));
        let _ = fs::remove_dir_all(&root_arc_fifo);

        // 3. Symlink at archive path preserves SourceArchive::Symlink -> SymlinkSource
        let root_symlink = tempdir("prov-archive-symlink");
        let sources_symlink = root_symlink.join("sources");
        fs::create_dir_all(&sources_symlink).unwrap();
        write_workspace_inputs(&root_symlink, &lock, &policy);
        let real_archive = root_symlink.join("real.crate");
        fs::write(&real_archive, b"aws-lc-rs-archive").unwrap();
        symlink(
            &real_archive,
            sources_symlink.join(format!("aws-lc-rs-{AWS_RS}.crate")),
        )
        .unwrap();
        fs::write(
            sources_symlink.join(format!("aws-lc-sys-{AWS_SYS}.crate")),
            b"aws-lc-sys-archive",
        )
        .unwrap();

        let sym_err = attest_locked_graph(&root_symlink, &sources_symlink, &permit).unwrap_err();
        assert!(matches!(
            sym_err,
            ProvenanceRefusal::SymlinkSource { ref name, .. } if name == "aws-lc-rs"
        ));
        let _ = fs::remove_dir_all(&root_symlink);
    }

    #[test]
    fn attest_locked_graph_rejects_oversized_lockfile_and_archive() {
        let (lock, policy, permit) = minimal_fixture();

        // 1. Oversized Cargo.lock
        let root_lock = tempdir("prov-oversized-lock");
        let sources_lock = root_lock.join("sources");
        fs::create_dir_all(root_lock.join("supply-chain")).unwrap();
        fs::create_dir_all(&sources_lock).unwrap();
        create_sized_file(
            &root_lock.join("Cargo.lock"),
            regular_file::MAX_MANIFEST_BYTES + 1,
        );
        fs::write(
            root_lock.join("supply-chain").join("approved-graph.toml"),
            &policy,
        )
        .unwrap();

        let lock_err = attest_locked_graph(&root_lock, &sources_lock, &permit).unwrap_err();
        match lock_err {
            ProvenanceRefusal::Input {
                input: "Cargo.lock",
                detail,
            } => {
                assert!(
                    detail.contains("maximum allowed size"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected ProvenanceRefusal::Input, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&root_lock);

        // 2. Oversized .crate archive
        let root_arc = tempdir("prov-oversized-archive");
        let sources_arc = root_arc.join("sources");
        fs::create_dir_all(&sources_arc).unwrap();
        write_workspace_inputs(&root_arc, &lock, &policy);
        create_sized_file(
            &sources_arc.join(format!("aws-lc-rs-{AWS_RS}.crate")),
            regular_file::MAX_ARCHIVE_BYTES + 1,
        );
        fs::write(
            sources_arc.join(format!("aws-lc-sys-{AWS_SYS}.crate")),
            b"aws-lc-sys-archive",
        )
        .unwrap();

        let arc_err = attest_locked_graph(&root_arc, &sources_arc, &permit).unwrap_err();
        match arc_err {
            ProvenanceRefusal::UnreadableSource { name, error, .. } => {
                assert_eq!(name, "aws-lc-rs");
                assert!(
                    error.contains("maximum allowed size"),
                    "unexpected error: {error}"
                );
            }
            other => panic!("expected ProvenanceRefusal::UnreadableSource, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&root_arc);
    }
}
