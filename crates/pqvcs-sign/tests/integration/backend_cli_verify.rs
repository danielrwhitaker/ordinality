//! `pqvcs-sign verify` and `inspect` (Requirements 9, 10). Task 5.4.

use crate::common;

use std::path::PathBuf;
use std::process::Output;

use common::Tool;
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::hash::HashAlgorithm;

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

/// A signed artifact in a fresh environment.
struct Signed {
    tool: Tool,
    key_id: String,
    artifact: PathBuf,
}

/// Signs `name` holding `bytes` with a new key of `profile`, with `flags`.
fn signed(profile: Profile, name: &str, bytes: &[u8], flags: &[&str]) -> Signed {
    let tool = Tool::new("verify");
    let (pair, secret) = KeyPair::generate_exportable(profile).unwrap();
    let artifact = tool.dir().join(name);
    std::fs::write(&artifact, bytes).unwrap();
    let out = tool
        .command(["sign"])
        .args(flags)
        .arg("--")
        .arg(name)
        .env("PQVCS_SIGNING_KEY", secret.to_text().unwrap().as_str())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    Signed {
        tool,
        key_id: hex::encode(pair.key_id().as_bytes()),
        artifact,
    }
}

impl Signed {
    fn verify(&self, file: &str, extra: &[&str]) -> Output {
        self.tool
            .command(["verify", file, "--key", &self.key_id])
            .args(extra)
            .output()
            .unwrap()
    }
}

fn other_key_id() -> String {
    let pair = KeyPair::generate(Profile::Strict).unwrap();
    hex::encode(pair.key_id().as_bytes())
}

/// Asserts a failed verification with `reason` in its one line.
fn assert_not_verified(out: &Output, reason: &str) {
    assert_eq!(out.status.code(), Some(1), "{}", stdout(out));
    let err = stderr(out);
    assert!(err.starts_with("NOT VERIFIED: "), "{err}");
    assert!(err.contains(reason), "{err}");
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(!stdout(out).contains("verified"));
}

/// Asserts a pre-verification setup error formatted with `pqvcs-sign:`.
fn assert_setup_error(out: &Output, reason: &str) {
    assert_eq!(out.status.code(), Some(1), "{}", stdout(out));
    let err = stderr(out);
    assert!(err.starts_with("pqvcs-sign: "), "{err}");
    assert!(!err.contains("NOT VERIFIED"), "{err}");
    assert!(err.contains(reason), "{err}");
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(stdout(out).is_empty(), "{}", stdout(out));
}

#[test]
fn success_prints_length_zero_for_empty_artifact() {
    let s = signed(Profile::Default, "empty.bin", b"", &[]);
    let out = s.verify("empty.bin", &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    let digest = format!("sha384:{}", hex::encode(HashAlgorithm::Sha384.digest(b"")));
    let expected_head = format!("verified empty.bin\n  digest     {digest}\n  length     0\n");
    assert!(text.starts_with(&expected_head), "{text}");
}

#[test]
fn success_prints_digest_key_profile_statement_and_labelled_claims() {
    let s = signed(
        Profile::Default,
        "app.tar.gz",
        b"bytes",
        &["--repo", "https://github.com/o/n", "--tag", "v1\x1b[2J"],
    );
    let out = s.verify("app.tar.gz", &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    let digest = format!(
        "sha384:{}",
        hex::encode(HashAlgorithm::Sha384.digest(b"bytes"))
    );
    let alg = if cfg!(feature = "mldsa-context") {
        "id-MLDSA87-ECDSA-P384-SHA512"
    } else {
        "pqvcs-interim-MLDSA87-ECDSA-P384-SHA512"
    };
    let expected_head = format!(
        "verified app.tar.gz\n  digest     {digest}\n  length     5\n  key        {}\n  profile    default ({alg})\n  \
         statement  sha384:",
        s.key_id
    );
    assert!(text.starts_with(&expected_head), "{text}");
    let checked_banner =
        "\nclaims checked (matched against your inputs; not attested by a third-party log):\n";
    let unchecked_banner = "\nunchecked signer claims (not checked by anyone):\n";
    let checked_pos = text.find(checked_banner).expect(&text);
    let unchecked_pos = text.find(unchecked_banner).expect(&text);
    assert!(checked_pos < unchecked_pos, "{text}");
    let checked_section = &text[checked_pos..=unchecked_pos];
    let unchecked_section = &text[unchecked_pos..];

    assert!(
        checked_section.contains("\n  name       \"app.tar.gz\"\n"),
        "{checked_section}"
    );
    assert!(!checked_section.contains("repository"), "{checked_section}");
    assert!(!checked_section.contains("revision"), "{checked_section}");
    assert!(!checked_section.contains("tag"), "{checked_section}");
    assert!(!checked_section.contains("run"), "{checked_section}");
    assert!(!checked_section.contains("signed at"), "{checked_section}");

    assert!(
        unchecked_section.contains("\n  repository \"https://github.com/o/n\"\n"),
        "{unchecked_section}"
    );
    assert!(
        unchecked_section.contains("\n  revision   (none)\n"),
        "{unchecked_section}"
    );
    // Control bytes from the file are escaped (Requirement 10.3).
    assert!(
        unchecked_section.contains("\n  tag        \"v1\\x1b[2J\"\n"),
        "{unchecked_section}"
    );
    assert!(
        unchecked_section.contains("\n  run        (none)\n"),
        "{unchecked_section}"
    );
    assert!(!text.contains('\x1b'));
    assert!(
        unchecked_section.contains("  signed at  "),
        "{unchecked_section}"
    );
    assert!(
        unchecked_section.contains(" (UTC)\n"),
        "{unchecked_section}"
    );
    assert!(text.ends_with("Pin the digest and the key, not the .pqsig file.\n"));
    assert!(stderr(&out).is_empty());
}

#[test]
fn key_ids_are_accepted_in_either_case_and_more_than_once() {
    let s = signed(Profile::Strict, "a", b"a", &[]);
    let upper = s.key_id.to_uppercase();
    let out = s
        .tool
        .command(["verify", "a", "--key", &other_key_id(), "--key", &upper])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains(&format!("  key        {}\n", s.key_id)));
}

#[test]
fn usage_errors_exit_with_status_2() {
    let s = signed(Profile::Strict, "a", b"a", &[]);
    let short = &s.key_id[..95];
    let not_hex = format!("{}g", &s.key_id[..95]);
    for args in [
        &["verify", "a"][..],
        &["verify", "a", "--key", short][..],
        &["verify", "a", "--key", &not_hex][..],
        &["verify", "a", "--key", &s.key_id, "--digest", "sha384:00"][..],
        &["verify", "a", "--key", &s.key_id, "--digest", "md5:00"][..],
        &["verify", "a", "--key", &s.key_id, "--profile", "weak"][..],
    ] {
        let out = s.tool.run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn key_not_pinned_names_the_claimed_key_and_warns() {
    let s = signed(Profile::Strict, "a", b"a", &[]);
    let out = s
        .tool
        .command(["verify", "a", "--key", &other_key_id()])
        .output()
        .unwrap();
    assert_not_verified(
        &out,
        &format!(
            "key not pinned: this file claims to be signed by key {}, which you did not pin. \
             Pin only a Key_ID the project publishes, never one read from a signature file.",
            s.key_id
        ),
    );
}

#[test]
fn a_changed_or_resized_file_is_rejected() {
    let s = signed(Profile::Default, "a", b"hello", &[]);
    std::fs::write(&s.artifact, b"hellO").unwrap();
    assert_not_verified(&s.verify("a", &[]), "digest mismatch");
    std::fs::write(&s.artifact, b"hello!").unwrap();
    assert_not_verified(&s.verify("a", &[]), "length mismatch");
    std::fs::write(&s.artifact, b"").unwrap();
    assert_not_verified(&s.verify("a", &[]), "length mismatch");
}

#[test]
fn a_missing_signature_file_is_rejected() {
    let s = signed(Profile::Strict, "a", b"a", &[]);
    std::fs::remove_file(s.tool.dir().join("a.pqsig")).unwrap();
    let out = s.verify("a", &[]);
    assert_not_verified(&out, "a.pqsig");
}

#[test]
fn sig_names_another_signature_file() {
    let s = signed(Profile::Strict, "a", b"a", &[]);
    #[allow(clippy::disallowed_methods)]
    std::fs::rename(s.tool.dir().join("a.pqsig"), s.tool.dir().join("elsewhere")).unwrap();
    let out = s.verify("a", &["--sig", "elsewhere"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[test]
fn a_renamed_file_is_rejected_unless_name_is_given() {
    let s = signed(Profile::Strict, "app-1.0.zip", b"old release", &[]);
    let dir = s.tool.dir();
    #[allow(clippy::disallowed_methods)]
    std::fs::rename(dir.join("app-1.0.zip"), dir.join("app-2.0.zip")).unwrap();
    #[allow(clippy::disallowed_methods)]
    std::fs::rename(dir.join("app-1.0.zip.pqsig"), dir.join("app-2.0.zip.pqsig")).unwrap();
    assert_not_verified(&s.verify("app-2.0.zip", &[]), "name mismatch");
    let out = s.verify("app-2.0.zip", &["--name", "app-1.0.zip"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[test]
fn tag_must_match_when_given() {
    let s = signed(Profile::Strict, "a", b"a", &["--tag", "v1.0"]);
    assert_eq!(s.verify("a", &["--tag", "v1.0"]).status.code(), Some(0));
    assert_not_verified(&s.verify("a", &["--tag", "v2.0"]), "tag mismatch");
    let untagged = signed(Profile::Strict, "b", b"b", &[]);
    assert_not_verified(&untagged.verify("b", &["--tag", "v1.0"]), "tag mismatch");
}

#[test]
fn digest_pins_work_across_hash_algorithms() {
    let bytes = b"pinned bytes";
    let s = signed(Profile::Strict, "a", bytes, &["--hash", "sha512"]);
    let sha384 = format!(
        "sha384:{}",
        hex::encode(HashAlgorithm::Sha384.digest(bytes))
    );
    let sha512 = format!(
        "sha512:{}",
        hex::encode(HashAlgorithm::Sha512.digest(bytes))
    );
    for pin in [&sha384, &sha512] {
        let out = s.verify("a", &["--digest", pin]);
        assert_eq!(out.status.code(), Some(0), "{pin}: {}", stderr(&out));
    }
    let wrong = format!(
        "sha384:{}",
        hex::encode(HashAlgorithm::Sha384.digest(b"other"))
    );
    assert_not_verified(&s.verify("a", &["--digest", &wrong]), "digest not pinned");
}

#[test]
fn the_other_profile_is_rejected() {
    let s = signed(Profile::Default, "a", b"a", &[]);
    assert_not_verified(&s.verify("a", &["--profile", "strict"]), "profile mismatch");
    assert_eq!(
        s.verify("a", &["--profile", "default"]).status.code(),
        Some(0)
    );
    let strict = signed(Profile::Strict, "b", b"b", &[]);
    assert_not_verified(
        &strict.verify("b", &["--profile", "default"]),
        "profile mismatch",
    );
}

#[test]
fn a_changed_signature_is_rejected() {
    let s = signed(Profile::Strict, "a", b"a", &[]);
    let sig = s.tool.dir().join("a.pqsig");
    let mut bytes = std::fs::read(&sig).unwrap();
    // The signature bytes are the file's last field.
    *bytes.last_mut().unwrap() ^= 0x01;
    std::fs::write(&sig, &bytes).unwrap();
    assert_not_verified(&s.verify("a", &[]), "bad signature");
}

#[test]
fn malformed_and_oversized_signature_files_are_rejected() {
    let s = signed(Profile::Strict, "a", b"a", &[]);
    let sig = s.tool.dir().join("a.pqsig");
    let good = std::fs::read(&sig).unwrap();
    std::fs::write(&sig, &good[..good.len() - 1]).unwrap();
    assert_not_verified(&s.verify("a", &[]), "malformed signature file");
    std::fs::write(&sig, b"\x1b[2Jnot a signature").unwrap();
    let out = s.verify("a", &[]);
    assert_not_verified(&out, "malformed signature file");
    assert!(!stderr(&out).contains('\x1b'));
    std::fs::write(&sig, vec![0u8; 64 * 1024 + 1]).unwrap();
    assert_not_verified(&s.verify("a", &[]), "larger than 64 KiB");
}

#[test]
fn a_directory_is_not_verified() {
    let s = signed(Profile::Strict, "a", b"a", &[]);
    std::fs::create_dir(s.tool.dir().join("d")).unwrap();
    std::fs::copy(s.tool.dir().join("a.pqsig"), s.tool.dir().join("d.pqsig")).unwrap();
    assert_not_verified(&s.verify("d", &[]), "not a regular file");
}

#[test]
fn inspect_shows_the_file_without_trusting_it() {
    let s = signed(
        Profile::Strict,
        "a",
        b"abc",
        &["--revision", "deadbeef", "--run", "r\n1"],
    );
    let out = s.tool.run(["inspect", "a.pqsig"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.starts_with("not verified: this only shows what the file says\n"));
    assert!(text.contains("\n  profile    strict (ML-DSA-87)\n"));
    assert!(text.contains(&format!("\n  key        {}\n", s.key_id)));
    let digest = format!(
        "sha384:{}",
        hex::encode(HashAlgorithm::Sha384.digest(b"abc"))
    );
    assert!(text.contains(&format!("\n  digest     {digest}\n")));
    assert!(text.contains("\n  length     3\n"));
    assert!(text.contains("\n  statement  sha384:"));
    assert!(
        text.contains("\nclaims made by the signer (not checked by anyone):\n"),
        "{text}"
    );
    assert!(text.contains("\n  revision   \"deadbeef\"\n"));
    assert!(text.contains("\n  run        \"r\\x0a1\"\n"), "{text}");
    assert!(text.contains("not the one above"));

    // The statement ID matches what verify reports.
    let verified = stdout(&s.verify("a", &[]));
    let line = |t: &str| {
        t.lines()
            .find(|l| l.trim_start().starts_with("statement"))
            .unwrap()
            .trim()
            .to_owned()
    };
    assert_eq!(line(&text), line(&verified));
}

#[test]
fn inspect_reports_a_malformed_file() {
    let tool = Tool::new("inspect-bad");
    std::fs::write(tool.dir().join("x.pqsig"), b"junk").unwrap();
    let out = tool.run(["inspect", "x.pqsig"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("malformed signature file"));
    let out = tool.run(["inspect", "missing.pqsig"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("missing.pqsig"));
}

#[cfg(unix)]
fn make_fifo(path: &std::path::Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success(), "mkfifo failed for {}", path.display());
}

#[cfg(unix)]
fn run_with_timeout(mut cmd: std::process::Command, timeout: std::time::Duration) -> Output {
    use std::process::Stdio;

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("command timed out after {timeout:?} (blocked on FIFO?)");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(unix)]
#[test]
fn fifo_and_directory_inputs_are_rejected_without_blocking() {
    let s = signed(Profile::Strict, "a", b"a", &[]);
    let sig_fifo = s.tool.dir().join("sig.fifo");
    let artifact_fifo = s.tool.dir().join("artifact.fifo");
    make_fifo(&sig_fifo);
    make_fifo(&artifact_fifo);
    std::fs::copy(
        s.tool.dir().join("a.pqsig"),
        s.tool.dir().join("artifact.fifo.pqsig"),
    )
    .unwrap();
    std::fs::create_dir(s.tool.dir().join("sigdir")).unwrap();

    let timeout = std::time::Duration::from_secs(3);

    // `inspect` on a FIFO must fail fast with status 1.
    let out = run_with_timeout(s.tool.command(["inspect", "sig.fifo"]), timeout);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("not a regular file"),
        "{}",
        stderr(&out)
    );

    let out = run_with_timeout(s.tool.command(["--json", "inspect", "sig.fifo"]), timeout);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("\"kind\":\"not_regular_file\""),
        "{}",
        stderr(&out)
    );

    // `inspect` on a directory must also fail with not_regular_file.
    let out = run_with_timeout(s.tool.command(["inspect", "sigdir"]), timeout);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("not a regular file"),
        "{}",
        stderr(&out)
    );

    // `verify --sig <fifo>` must fail fast without hanging.
    let out = run_with_timeout(
        s.tool
            .command(["verify", "a", "--key", &s.key_id, "--sig", "sig.fifo"]),
        timeout,
    );
    assert_not_verified(&out, "not a regular file");

    let out = run_with_timeout(
        s.tool.command([
            "--json", "verify", "a", "--key", &s.key_id, "--sig", "sig.fifo",
        ]),
        timeout,
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("\"kind\":\"not_regular_file\""),
        "{}",
        stderr(&out)
    );

    // `verify --key-file <fifo>` must fail fast without hanging, with a setup error prefix.
    let out = run_with_timeout(
        s.tool.command(["verify", "a", "--key-file", "sig.fifo"]),
        timeout,
    );
    assert_setup_error(&out, "not a regular file");

    // `verify <fifo>` must fail fast without hanging.
    let out = run_with_timeout(
        s.tool
            .command(["verify", "artifact.fifo", "--key", &s.key_id]),
        timeout,
    );
    assert_not_verified(&out, "not a regular file");

    let out = run_with_timeout(
        s.tool
            .command(["--json", "verify", "artifact.fifo", "--key", &s.key_id]),
        timeout,
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("\"kind\":\"not_regular_file\""),
        "{}",
        stderr(&out)
    );
}

#[test]
fn repo_revision_and_run_claims_must_match_when_given() {
    let repo = "https://github.com/org/repo";
    let rev = "0123456789abcdef0123456789abcdef01234567";
    let run = "https://github.com/org/repo/actions/runs/42/attempts/1";
    let s = signed(
        Profile::Strict,
        "a",
        b"payload",
        &["--repo", repo, "--revision", rev, "--run", run],
    );
    assert_eq!(
        s.verify("a", &["--repo", repo, "--revision", rev, "--run", run])
            .status
            .code(),
        Some(0)
    );
    assert_not_verified(
        &s.verify("a", &["--repo", "https://github.com/other/repo"]),
        "repository mismatch",
    );
    assert_not_verified(
        &s.verify("a", &["--revision", "deadbeef"]),
        "revision mismatch",
    );
    assert_not_verified(
        &s.verify(
            "a",
            &["--run", "https://github.com/org/repo/actions/runs/99"],
        ),
        "run mismatch",
    );

    // Absent claims are treated as mismatches when expected.
    let minimal = signed(Profile::Strict, "b", b"payload", &[]);
    assert_not_verified(
        &minimal.verify("b", &["--repo", repo]),
        "repository mismatch",
    );
    assert_not_verified(
        &minimal.verify("b", &["--revision", rev]),
        "revision mismatch",
    );
    assert_not_verified(&minimal.verify("b", &["--run", run]), "run mismatch");
}

#[test]
fn key_file_loads_pins_ignores_comments_and_rejects_invalid_before_reading_artifacts() {
    let s = signed(Profile::Strict, "a", b"a", &[]);
    let other = other_key_id();
    let keys_path = s.tool.dir().join("RELEASE_KEYS.txt");
    std::fs::write(
        &keys_path,
        format!(
            "# Project release keys\n\n  {other} # old key\n{}\n",
            s.key_id.to_uppercase()
        ),
    )
    .unwrap();

    let out = s
        .tool
        .run(["verify", "--key-file", "RELEASE_KEYS.txt", "a"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains(&format!("  key        {}\n", s.key_id)));

    // Repeatable --key-file and merging with inline --key.
    let other_file = s.tool.dir().join("other.txt");
    std::fs::write(&other_file, format!("{other}\n")).unwrap();
    let out = s.tool.run([
        "verify",
        "--key-file",
        "other.txt",
        "--key-file",
        "RELEASE_KEYS.txt",
        "a",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let out = s
        .tool
        .run(["verify", "--key-file", "other.txt", "--key", &s.key_id, "a"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Invalid hex, empty, or missing key file fails before reading any artifact
    // (even a missing one), using the `pqvcs-sign:` setup error prefix.
    let bad_keys = s.tool.dir().join("bad-keys.txt");
    std::fs::write(&bad_keys, "# comment\nnot-hex\n").unwrap();
    let out = s.tool.run([
        "verify",
        "--key-file",
        "bad-keys.txt",
        "does-not-exist.tar.gz",
    ]);
    assert_setup_error(&out, "bad-keys.txt");
    assert!(stderr(&out).contains("line 2"), "{}", stderr(&out));

    let empty_keys = s.tool.dir().join("empty-keys.txt");
    std::fs::write(&empty_keys, "# only comments\n   \n").unwrap();
    let out = s.tool.run([
        "verify",
        "--key-file",
        "empty-keys.txt",
        "does-not-exist.tar.gz",
    ]);
    assert_setup_error(&out, "no Key_IDs");

    let out = s.tool.run([
        "verify",
        "--key-file",
        "missing-keys.txt",
        "does-not-exist.tar.gz",
    ]);
    assert_setup_error(&out, "missing-keys.txt");
}

#[test]
fn batch_verify_and_sig_dir_work_in_human_and_quiet_modes() {
    let tool = Tool::new("verify-batch");
    let (pair, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let key_id = hex::encode(pair.key_id().as_bytes());
    let key_file = tool.dir().join("keys.txt");
    std::fs::write(&key_file, format!("# release key\n{key_id}\n")).unwrap();

    std::fs::create_dir_all(tool.dir().join("dist")).unwrap();
    std::fs::create_dir_all(tool.dir().join("sigs")).unwrap();
    for (name, data) in [
        ("dist/one.tar.gz", b"one".as_slice()),
        ("dist/two.tar.gz", b"two".as_slice()),
        ("dist/three.tar.gz", b"three".as_slice()),
    ] {
        std::fs::write(tool.dir().join(name), data).unwrap();
    }

    let sign_out = tool
        .command([
            "sign",
            "--out-dir",
            "sigs",
            "--tag",
            "v1.0",
            "dist/one.tar.gz",
            "dist/two.tar.gz",
            "dist/three.tar.gz",
        ])
        .env("PQVCS_SIGNING_KEY", secret.to_text().unwrap().as_str())
        .output()
        .unwrap();
    assert_eq!(sign_out.status.code(), Some(0), "{}", stderr(&sign_out));

    // All pass in human mode with --sig-dir and --key-file.
    let out = tool.run([
        "verify",
        "--key-file",
        "keys.txt",
        "--sig-dir",
        "sigs",
        "--tag",
        "v1.0",
        "dist/one.tar.gz",
        "dist/two.tar.gz",
        "dist/three.tar.gz",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("verified dist/one.tar.gz\n"), "{text}");
    assert!(text.contains("verified dist/two.tar.gz\n"), "{text}");
    assert!(text.contains("verified dist/three.tar.gz\n"), "{text}");
    assert!(text.ends_with("Pin the digest and the key, not the .pqsig file.\n"));
    assert!(stderr(&out).is_empty());

    // All pass in quiet mode.
    let q_ok = tool.run([
        "verify",
        "--quiet",
        "--key-file",
        "keys.txt",
        "--sig-dir",
        "sigs",
        "--tag",
        "v1.0",
        "dist/one.tar.gz",
        "dist/two.tar.gz",
        "dist/three.tar.gz",
    ]);
    assert_eq!(q_ok.status.code(), Some(0));
    assert!(q_ok.stdout.is_empty());
    assert!(q_ok.stderr.is_empty());

    // Tamper with the second file: verifies every file, reports failure, exits 1.
    std::fs::write(tool.dir().join("dist/two.tar.gz"), b"TWO").unwrap();
    let fail = tool.run([
        "verify",
        "--key-file",
        "keys.txt",
        "--sig-dir",
        "sigs",
        "--tag",
        "v1.0",
        "dist/one.tar.gz",
        "dist/two.tar.gz",
        "dist/three.tar.gz",
    ]);
    assert_eq!(fail.status.code(), Some(1));
    let fail_out = stdout(&fail);
    let fail_err = stderr(&fail);
    assert!(
        fail_out.contains("verified dist/one.tar.gz\n"),
        "{fail_out}"
    );
    assert!(
        fail_out.contains("verified dist/three.tar.gz\n"),
        "{fail_out}"
    );
    assert!(
        !fail_out.contains("verified dist/two.tar.gz\n"),
        "{fail_out}"
    );
    assert!(
        fail_err.contains("NOT VERIFIED dist/two.tar.gz: digest mismatch"),
        "{fail_err}"
    );
    let err_lines: Vec<&str> = fail_err.lines().collect();
    assert_eq!(err_lines.len(), 2, "{fail_err}");
    assert!(
        err_lines[0].starts_with("NOT VERIFIED dist/two.tar.gz: digest mismatch"),
        "{fail_err}"
    );
    assert_eq!(
        err_lines[1], "1 of 3 files failed verification",
        "{fail_err}"
    );

    // Partial failure in quiet mode suppresses stdout and reports on stderr.
    let q_fail = tool.run([
        "verify",
        "-q",
        "--key-file",
        "keys.txt",
        "--sig-dir",
        "sigs",
        "dist/one.tar.gz",
        "dist/two.tar.gz",
        "dist/three.tar.gz",
    ]);
    assert_eq!(q_fail.status.code(), Some(1));
    assert!(q_fail.stdout.is_empty());
    let q_err = stderr(&q_fail);
    let q_err_lines: Vec<&str> = q_err.lines().collect();
    assert_eq!(q_err_lines.len(), 2, "{q_err}");
    assert!(q_err_lines[0].starts_with("NOT VERIFIED dist/two.tar.gz: digest mismatch"));
    assert_eq!(q_err_lines[1], "1 of 3 files failed verification");
}

#[test]
fn verify_claim_flags_move_matching_claims_into_checked_section() {
    let repo = "https://github.com/o/n";
    let rev = "0123456789abcdef";
    let tag = "v1.0";
    let run = "https://github.com/o/n/actions/runs/42";
    let s = signed(
        Profile::Strict,
        "app.tar.gz",
        b"release-bytes",
        &[
            "--repo",
            repo,
            "--revision",
            rev,
            "--tag",
            tag,
            "--run",
            run,
        ],
    );

    let checked_banner =
        "\nclaims checked (matched against your inputs; not attested by a third-party log):\n";
    let unchecked_banner = "\nunchecked signer claims (not checked by anyone):\n";

    // Supplying --repo and --tag marks name, repository, and tag as checked,
    // leaving revision, run, and signed at unchecked.
    let out = s.verify("app.tar.gz", &["--repo", repo, "--tag", tag]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    let checked_pos = text.find(checked_banner).expect(&text);
    let unchecked_pos = text.find(unchecked_banner).expect(&text);
    let checked = &text[checked_pos..=unchecked_pos];
    let unchecked = &text[unchecked_pos..];

    assert!(
        checked.contains("\n  name       \"app.tar.gz\"\n"),
        "{checked}"
    );
    assert!(
        checked.contains(&format!("\n  repository \"{repo}\"\n")),
        "{checked}"
    );
    assert!(
        checked.contains(&format!("\n  tag        \"{tag}\"\n")),
        "{checked}"
    );
    assert!(!checked.contains("revision"), "{checked}");
    assert!(!checked.contains("run"), "{checked}");
    assert!(!checked.contains("signed at"), "{checked}");

    assert!(
        unchecked.contains(&format!("\n  revision   \"{rev}\"\n")),
        "{unchecked}"
    );
    assert!(
        unchecked.contains(&format!("\n  run        \"{run}\"\n")),
        "{unchecked}"
    );
    assert!(unchecked.contains("\n  signed at  "), "{unchecked}");
    assert!(!unchecked.contains("repository"), "{unchecked}");
    assert!(!unchecked.contains("tag"), "{unchecked}");

    // Supplying all four optional claim flags leaves only signed at unchecked.
    let out_all = s.verify(
        "app.tar.gz",
        &[
            "--repo",
            repo,
            "--revision",
            rev,
            "--tag",
            tag,
            "--run",
            run,
        ],
    );
    assert_eq!(out_all.status.code(), Some(0), "{}", stderr(&out_all));
    let text_all = stdout(&out_all);
    let checked_pos = text_all.find(checked_banner).expect(&text_all);
    let unchecked_pos = text_all.find(unchecked_banner).expect(&text_all);
    let checked_all = &text_all[checked_pos..=unchecked_pos];
    let unchecked_all = &text_all[unchecked_pos..];

    assert!(
        checked_all.contains("\n  name       \"app.tar.gz\"\n"),
        "{checked_all}"
    );
    assert!(
        checked_all.contains(&format!("\n  repository \"{repo}\"\n")),
        "{checked_all}"
    );
    assert!(
        checked_all.contains(&format!("\n  revision   \"{rev}\"\n")),
        "{checked_all}"
    );
    assert!(
        checked_all.contains(&format!("\n  tag        \"{tag}\"\n")),
        "{checked_all}"
    );
    assert!(
        checked_all.contains(&format!("\n  run        \"{run}\"\n")),
        "{checked_all}"
    );
    assert!(unchecked_all.contains("\n  signed at  "), "{unchecked_all}");
    assert!(!unchecked_all.contains("repository"), "{unchecked_all}");
    assert!(!unchecked_all.contains("revision"), "{unchecked_all}");
    assert!(!unchecked_all.contains("tag"), "{unchecked_all}");
    assert!(!unchecked_all.contains("run"), "{unchecked_all}");
}

#[test]
fn sig_dir_preflight_rejects_missing_and_non_directory_before_reading_files() {
    let tool = Tool::new("verify-sig-dir-preflight");
    let key_id = other_key_id();
    let regular = tool.dir().join("regular_file");
    std::fs::write(&regular, b"not a directory").unwrap();

    // Missing --sig-dir in human mode: single setup error before any file loop.
    let out = tool.run([
        "verify",
        "--key",
        &key_id,
        "--sig-dir",
        "missing_dir",
        "a",
        "b",
        "c",
    ]);
    assert_setup_error(&out, "missing_dir");

    // Missing --sig-dir in --json mode: single error envelope, no per-file `failed` entries.
    let out_json = tool.run([
        "verify",
        "--json",
        "--key",
        &key_id,
        "--sig-dir",
        "missing_dir",
        "a",
        "b",
        "c",
    ]);
    assert_eq!(out_json.status.code(), Some(1));
    assert!(out_json.stdout.is_empty(), "{}", stdout(&out_json));
    let json_err = stderr(&out_json);
    assert_eq!(json_err.lines().count(), 1, "{json_err}");
    assert!(
        json_err.contains("\"kind\":\"sig_dir_error\""),
        "{json_err}"
    );
    assert!(!json_err.contains("\"failed\""), "{json_err}");

    // Regular file as --sig-dir in human mode: fails fast with non-directory error.
    let out_file = tool.run([
        "verify",
        "--key",
        &key_id,
        "--sig-dir",
        "regular_file",
        "a",
        "b",
    ]);
    assert_setup_error(&out_file, "not a directory");
    assert!(
        stderr(&out_file).contains("regular_file"),
        "{}",
        stderr(&out_file)
    );

    // Regular file as --sig-dir in --json mode: single error envelope, no per-file `failed` entries.
    let out_file_json = tool.run([
        "verify",
        "--json",
        "--key",
        &key_id,
        "--sig-dir",
        "regular_file",
        "a",
        "b",
    ]);
    assert_eq!(out_file_json.status.code(), Some(1));
    assert!(
        out_file_json.stdout.is_empty(),
        "{}",
        stdout(&out_file_json)
    );
    let file_json_err = stderr(&out_file_json);
    assert_eq!(file_json_err.lines().count(), 1, "{file_json_err}");
    assert!(
        file_json_err.contains("\"kind\":\"sig_dir_error\""),
        "{file_json_err}"
    );
    assert!(file_json_err.contains("not a directory"), "{file_json_err}");
    assert!(!file_json_err.contains("\"failed\""), "{file_json_err}");

    // Single-file verify with invalid --sig-dir also uses the setup error prefix.
    let out_single = tool.run(["verify", "--key", &key_id, "--sig-dir", "regular_file", "a"]);
    assert_setup_error(&out_single, "not a directory");
}

#[test]
fn single_file_flags_with_multiple_files_exit_with_status_2() {
    let s = signed(Profile::Strict, "a", b"a", &[]);
    let digest = format!("sha384:{}", hex::encode(HashAlgorithm::Sha384.digest(b"a")));
    for args in [
        &["verify", "--key", &s.key_id, "--sig", "a.pqsig", "a", "b"][..],
        &["verify", "--key", &s.key_id, "--name", "a", "a", "b"][..],
        &["verify", "--key", &s.key_id, "--digest", &digest, "a", "b"][..],
        &[
            "verify",
            "--key",
            &s.key_id,
            "--sig",
            "a.pqsig",
            "--sig-dir",
            "sigs",
            "a",
        ][..],
    ] {
        let out = s.tool.run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, stderr: {}",
            stderr(&out)
        );
    }
}

#[test]
fn batch_verify_parallel_preserves_exact_input_order_for_valid_and_mixed_batches() {
    let tool = Tool::new("verify-parallel-order");
    let (pair, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let (other_pair, other_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let key_id = hex::encode(pair.key_id().as_bytes());
    let _ = other_pair;

    let dist = tool.dir().join("dist");
    std::fs::create_dir_all(&dist).unwrap();

    let names: Vec<String> = (0..10).map(|i| format!("dist/pkg-{i:02}.tar.gz")).collect();
    for (i, rel) in names.iter().enumerate() {
        let payload = vec![u8::try_from(i).unwrap(); 4096 + i * 19];
        std::fs::write(tool.dir().join(rel), payload).unwrap();
    }

    // Sign all 10 files with the pinned key.
    let sign_out = tool
        .command(["sign", "--tag", "v2.0", "--"])
        .args(&names)
        .env("PQVCS_SIGNING_KEY", secret.to_text().unwrap().as_str())
        .output()
        .unwrap();
    assert_eq!(sign_out.status.code(), Some(0), "{}", stderr(&sign_out));

    // All-valid batch in human mode: verified blocks appear in exact input order.
    let ok_human = tool
        .command(["verify", "--key", &key_id, "--tag", "v2.0", "--"])
        .args(&names)
        .output()
        .unwrap();
    assert_eq!(ok_human.status.code(), Some(0), "{}", stderr(&ok_human));
    assert!(stderr(&ok_human).is_empty());
    let ok_text = stdout(&ok_human);
    let verified_headers: Vec<&str> = ok_text
        .lines()
        .filter(|l| l.starts_with("verified "))
        .collect();
    let expected_headers: Vec<String> = names.iter().map(|n| format!("verified {n}")).collect();
    assert_eq!(verified_headers, expected_headers);
    assert!(ok_text.ends_with("Pin the digest and the key, not the .pqsig file.\n"));

    // All-valid batch in JSON mode: `files` entries appear in exact input order.
    let ok_json = tool
        .command(["verify", "--json", "--key", &key_id, "--tag", "v2.0", "--"])
        .args(&names)
        .output()
        .unwrap();
    assert_eq!(ok_json.status.code(), Some(0), "{}", stderr(&ok_json));
    assert!(stderr(&ok_json).is_empty());
    let json_text = stdout(&ok_json);
    let mut last_pos = 0;
    for rel in &names {
        let needle = format!("\"file\":\"{rel}\"");
        let pos = json_text.find(&needle).expect(&json_text);
        assert!(pos >= last_pos, "out of order for {rel}: {json_text}");
        last_pos = pos;
    }

    // Introduce failures at indices 1 (digest mismatch), 4 (missing .pqsig),
    // and 7 (unpinned signer key).
    let mut tampered = std::fs::read(tool.dir().join(&names[1])).unwrap();
    tampered[0] ^= 0x01;
    std::fs::write(tool.dir().join(&names[1]), tampered).unwrap();

    std::fs::remove_file(tool.dir().join(format!("{}.pqsig", names[4]))).unwrap();

    let resign_out = tool
        .command(["sign", "--force", "--tag", "v2.0", "--", &names[7]])
        .env(
            "PQVCS_SIGNING_KEY",
            other_secret.to_text().unwrap().as_str(),
        )
        .output()
        .unwrap();
    assert_eq!(resign_out.status.code(), Some(0), "{}", stderr(&resign_out));

    // Mixed batch in human mode: verified stdout and NOT VERIFIED stderr lines
    // both appear in exact input argument order.
    let mix_human = tool
        .command(["verify", "--key", &key_id, "--tag", "v2.0", "--"])
        .args(&names)
        .output()
        .unwrap();
    assert_eq!(mix_human.status.code(), Some(1));
    let mix_out = stdout(&mix_human);
    let mix_err = stderr(&mix_human);
    let mix_verified: Vec<&str> = mix_out
        .lines()
        .filter(|l| l.starts_with("verified "))
        .collect();
    let expected_ok: Vec<String> = [0, 2, 3, 5, 6, 8, 9]
        .iter()
        .map(|&i| format!("verified {}", names[i]))
        .collect();
    assert_eq!(mix_verified, expected_ok);

    let err_lines: Vec<&str> = mix_err.lines().collect();
    assert_eq!(err_lines.len(), 4, "{mix_err}");
    assert!(
        err_lines[0].starts_with(&format!("NOT VERIFIED {}: digest mismatch", names[1])),
        "{mix_err}"
    );
    assert!(
        err_lines[1].starts_with(&format!("NOT VERIFIED {}: ", names[4])),
        "{mix_err}"
    );
    assert!(
        err_lines[2].starts_with(&format!("NOT VERIFIED {}: key not pinned", names[7])),
        "{mix_err}"
    );
    assert_eq!(
        err_lines[3], "3 of 10 files failed verification",
        "{mix_err}"
    );

    // Mixed batch in quiet mode: no stdout, identical stderr lines.
    let mix_quiet = tool
        .command(["verify", "--quiet", "--key", &key_id, "--tag", "v2.0", "--"])
        .args(&names)
        .output()
        .unwrap();
    assert_eq!(mix_quiet.status.code(), Some(1));
    assert!(mix_quiet.stdout.is_empty());
    assert_eq!(stderr(&mix_quiet), mix_err);

    // Mixed batch in JSON mode: empty stdout, single error envelope on stderr
    // with `kind` from the first failing file and `verified`/`failed` in input order.
    let mix_json = tool
        .command(["verify", "--json", "--key", &key_id, "--tag", "v2.0", "--"])
        .args(&names)
        .output()
        .unwrap();
    assert_eq!(mix_json.status.code(), Some(1));
    assert!(mix_json.stdout.is_empty());
    let mix_json_err = stderr(&mix_json);
    assert_eq!(mix_json_err.lines().count(), 1, "{mix_json_err}");
    assert!(
        mix_json_err.contains("\"kind\":\"digest_mismatch\""),
        "{mix_json_err}"
    );
    let p1 = mix_json_err.find(&names[1]).expect(&mix_json_err);
    let p4 = mix_json_err.find(&names[4]).expect(&mix_json_err);
    let p7 = mix_json_err.find(&names[7]).expect(&mix_json_err);
    assert!(
        p1 < p4 && p4 < p7,
        "failed array out of order: {mix_json_err}"
    );
}
