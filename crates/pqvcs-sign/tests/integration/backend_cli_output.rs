//! A closed standard output ends a command cleanly instead of panicking
//! (Requirements 1.5, 16.2), as in `pqvcs-sign inspect x.pqsig | head -0`.

use crate::common;

use std::process::{Output, Stdio};

use common::Tool;
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};

/// Runs `args` with standard output connected to a pipe whose read end is
/// already closed, so the first write fails with a broken pipe.
fn run_with_closed_stdout(tool: &Tool, args: &[&str], env: &[(&str, &str)]) -> Output {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    tool.command(args)
        .envs(env.iter().copied())
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

#[test]
fn every_printing_command_exits_cleanly_on_a_closed_pipe() {
    let tool = Tool::new("closed-stdout");
    let (pair, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let text = secret.to_text().unwrap();
    let env = [("PQVCS_SIGNING_KEY", text.as_str())];
    let id = hex::encode(pair.key_id().as_bytes());
    std::fs::write(tool.dir().join("a"), b"a").unwrap();
    let signed = tool.command(["sign", "a"]).envs(env).output().unwrap();
    assert_eq!(signed.status.code(), Some(0));
    std::fs::write(tool.dir().join("b"), b"b").unwrap();

    for args in [
        &["--version"][..],
        &["key"][..],
        &["inspect", "a.pqsig"][..],
        &["verify", "a", "--key", &id][..],
        &["sign", "--tag", "v1", "b"][..],
        &["keygen", "--out", "new-key"][..],
    ] {
        let out = run_with_closed_stdout(&tool, args, &env);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains("panicked"), "{args:?}: {err}");
        assert_eq!(out.status.code(), Some(0), "{args:?}: {err}");
    }
    // The work was still done.
    assert!(tool.dir().join("b.pqsig").is_file());
    assert!(tool.dir().join("new-key").is_file());
}

#[test]
fn a_failure_still_reports_on_standard_error() {
    let tool = Tool::new("closed-stdout-failure");
    std::fs::write(tool.dir().join("x.pqsig"), b"junk").unwrap();
    let out = run_with_closed_stdout(&tool, &["inspect", "x.pqsig"], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("malformed signature file"));
}

/// A closed standard output stops the printing, never the signing: every file
/// in the batch gets its signature.
#[test]
fn a_closed_pipe_does_not_stop_batch_signing() {
    let tool = Tool::new("closed-stdout-batch");
    let (_, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let text = secret.to_text().unwrap();
    let env = [("PQVCS_SIGNING_KEY", text.as_str())];
    for f in ["a", "b", "c"] {
        std::fs::write(tool.dir().join(f), f).unwrap();
    }
    let out = run_with_closed_stdout(&tool, &["sign", "--tag", "v1", "a", "b", "c"], &env);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    for f in ["a", "b", "c"] {
        assert!(
            tool.dir().join(format!("{f}.pqsig")).is_file(),
            "{f}: {err}"
        );
    }
}

/// With standard output closed, a file that can't be signed still fails the
/// command and is listed as not signed.
#[test]
fn a_closed_pipe_does_not_hide_a_signing_failure() {
    let tool = Tool::new("closed-stdout-batch-failure");
    let (_, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let text = secret.to_text().unwrap();
    let env = [("PQVCS_SIGNING_KEY", text.as_str())];
    for f in ["a", "b", "c"] {
        std::fs::write(tool.dir().join(f), f).unwrap();
    }
    // A non-empty directory where b's signature goes: the --force move onto
    // it fails, on Linux and on Windows.
    std::fs::create_dir_all(tool.dir().join("b.pqsig").join("x")).unwrap();
    let out = run_with_closed_stdout(&tool, &["sign", "--force", "a", "b", "c"], &env);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(tool.dir().join("a.pqsig").is_file(), "{err}");
    assert!(!tool.dir().join("c.pqsig").exists(), "{err}");
    assert!(err.contains("could not sign b"), "{err}");
    assert!(err.contains("not signed:\n  b\n  c"), "{err}");
}

/// With standard output closed, batch verification still verifies every file
/// and reports failures on standard error instead of hiding them behind a
/// broken pipe.
#[test]
fn a_closed_pipe_does_not_hide_a_batch_verify_failure() {
    let tool = Tool::new("closed-stdout-batch-verify");
    let (pair, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let text = secret.to_text().unwrap();
    let id = hex::encode(pair.key_id().as_bytes());
    let env = [("PQVCS_SIGNING_KEY", text.as_str())];
    for f in ["a", "b", "c"] {
        std::fs::write(tool.dir().join(f), f).unwrap();
    }
    let signed = tool
        .command(["sign", "a", "b", "c"])
        .envs(env)
        .output()
        .unwrap();
    assert_eq!(signed.status.code(), Some(0));

    // All valid: exits 0 cleanly on closed stdout.
    let ok = run_with_closed_stdout(&tool, &["verify", "--key", &id, "a", "b", "c"], &[]);
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Tamper with b: exits 1 and reports failure on stderr.
    std::fs::write(tool.dir().join("b"), "B").unwrap();
    let fail = run_with_closed_stdout(&tool, &["verify", "--key", &id, "a", "b", "c"], &[]);
    let err = String::from_utf8_lossy(&fail.stderr);
    assert_eq!(fail.status.code(), Some(1), "{err}");
    assert!(err.contains("NOT VERIFIED b: digest mismatch"), "{err}");
}
