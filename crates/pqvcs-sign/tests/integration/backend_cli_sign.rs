//! `pqvcs-sign sign` (Requirements 5.2, 5.5, 5.6, 7.3, 8). Task 5.3.
//!
//! Signatures are checked with the kernel's `verify_artifact` directly, so
//! these tests don't depend on the `verify` command.

use crate::common;

use std::path::{Path, PathBuf};
use std::process::Output;

use common::Tool;
use pqvcs_kernel_primitives::artifact::{verify_artifact, VerifiedArtifact, VerifyOptions};
use pqvcs_kernel_primitives::crypto::{KeyId, KeyPair, Profile};
use pqvcs_kernel_primitives::hash::HashAlgorithm;

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

/// A fresh exportable key: its Key_ID and Secret_Key_Text.
fn new_key(profile: Profile) -> (KeyId, String) {
    let (pair, secret) = KeyPair::generate_exportable(profile).unwrap();
    (pair.key_id(), secret.to_text().unwrap().as_str().to_owned())
}

/// Runs `sign` with `key` in `PQVCS_SIGNING_KEY`.
fn sign(tool: &Tool, key: &str, args: &[&str]) -> Output {
    tool.command(std::iter::once("sign").chain(args.iter().copied()))
        .env("PQVCS_SIGNING_KEY", key)
        .output()
        .unwrap()
}

fn write(tool: &Tool, name: &str, bytes: &[u8]) -> PathBuf {
    let path = tool.dir().join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    path
}

fn verify(
    sig: &Path,
    artifact: &Path,
    key: KeyId,
    name: &[u8],
    tag: Option<&[u8]>,
) -> VerifiedArtifact {
    let bytes = std::fs::read(sig).unwrap();
    let pins = [key];
    let opts = VerifyOptions {
        pins: &pins,
        profile: None,
        digest_pin: None,
        expected_name: name,
        expected_repo: None,
        expected_revision: None,
        expected_tag: tag,
        expected_run: None,
    };
    let mut file = std::fs::File::open(artifact).unwrap();
    verify_artifact(&bytes, &mut file, &opts).unwrap()
}

/// Names in `dir` that look like leftover temporary files.
fn temporaries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp-"))
        .collect()
}

#[test]
fn signs_each_file_next_to_it_with_sha384_by_default() {
    let tool = Tool::new("sign-basic");
    let (id, key) = new_key(Profile::Default);
    write(&tool, "app.tar.gz", b"release bytes");
    write(&tool, "sub/notes.txt", b"");
    let out = sign(&tool, &key, &["app.tar.gz", "sub/notes.txt"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let text = stdout(&out);
    let hex_id = hex::encode(id.as_bytes());
    for (file, bytes) in [
        ("app.tar.gz", &b"release bytes"[..]),
        ("sub/notes.txt", &b""[..]),
    ] {
        let sig = tool.dir().join(format!("{file}.pqsig"));
        let name = Path::new(file).file_name().unwrap().to_str().unwrap();
        let v = verify(&sig, &tool.dir().join(file), id, name.as_bytes(), None);
        let digest = format!(
            "sha384:{}",
            hex::encode(HashAlgorithm::Sha384.digest(bytes))
        );
        assert_eq!(v.digest.render(), digest);
        assert_eq!(v.length, bytes.len() as u64);
        let block = format!(
            "signed {file}\n  digest {digest}\n  key {hex_id}\n  signature {}\n",
            Path::new(file)
                .with_file_name(format!("{name}.pqsig"))
                .display()
        );
        assert!(text.contains(&block), "{text}\nmissing:\n{block}");
    }
    assert!(!text.contains("gh release upload"));
    assert!(temporaries(tool.dir()).is_empty());
    assert!(temporaries(&tool.dir().join("sub")).is_empty());
}

#[test]
fn sha512_and_strict_profile() {
    let tool = Tool::new("sign-sha512");
    let (id, key) = new_key(Profile::Strict);
    let f = write(&tool, "f.bin", &[7u8; 100_000]);
    let out = sign(&tool, &key, &["--hash", "sha512", "f.bin"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = verify(&tool.dir().join("f.bin.pqsig"), &f, id, b"f.bin", None);
    assert_eq!(v.digest.alg(), HashAlgorithm::Sha512);
    assert_eq!(v.profile, Profile::Strict);
}

#[test]
fn claims_come_from_the_flags_and_the_clock() {
    let tool = Tool::new("sign-claims");
    let (id, key) = new_key(Profile::Default);
    let f = write(&tool, "app.zip", b"zip");
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let out = sign(
        &tool,
        &key,
        &[
            "--name",
            "app-1.0.zip",
            "--repo",
            "https://github.com/o/n",
            "--revision",
            "abc123",
            "--tag",
            "v1.0",
            "--run",
            "https://github.com/o/n/actions/runs/1/attempts/1",
            "app.zip",
        ],
    );
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = verify(
        &tool.dir().join("app.zip.pqsig"),
        &f,
        id,
        b"app-1.0.zip",
        Some(b"v1.0"),
    );
    let c = &v.claims;
    assert_eq!(c.name.as_deref(), Some(&b"app-1.0.zip"[..]));
    assert_eq!(
        c.source_repository.as_deref(),
        Some(&b"https://github.com/o/n"[..])
    );
    assert_eq!(c.source_revision.as_deref(), Some(&b"abc123"[..]));
    assert_eq!(c.release_tag.as_deref(), Some(&b"v1.0"[..]));
    assert_eq!(
        c.ci_run.as_deref(),
        Some(&b"https://github.com/o/n/actions/runs/1/attempts/1"[..])
    );
    assert!(before <= c.signing_time && c.signing_time <= after);
    // Empty flags mean absent claims.
    let out = sign(&tool, &key, &["--force", "--repo", "", "app.zip"]);
    assert_eq!(out.status.code(), Some(0));
    let v = verify(&tool.dir().join("app.zip.pqsig"), &f, id, b"app.zip", None);
    assert_eq!(v.claims.source_repository, None);
    assert_eq!(v.claims.release_tag, None);
}

#[test]
fn name_needs_exactly_one_file() {
    let tool = Tool::new("sign-name-two");
    let (_, key) = new_key(Profile::Strict);
    write(&tool, "a", b"a");
    write(&tool, "b", b"b");
    let out = sign(&tool, &key, &["--name", "x", "a", "b"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!tool.dir().join("a.pqsig").exists());
}

#[test]
fn out_dir_holds_the_signatures() {
    let tool = Tool::new("sign-out-dir");
    let (id, key) = new_key(Profile::Strict);
    let f = write(&tool, "dist/app", b"app");
    std::fs::create_dir_all(tool.dir().join("sigs")).unwrap();
    let out = sign(&tool, &key, &["--out-dir", "sigs", "dist/app"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    verify(&tool.dir().join("sigs/app.pqsig"), &f, id, b"app", None);
    assert!(!tool.dir().join("dist/app.pqsig").exists());
}

#[test]
fn existing_signatures_are_refused_before_anything_is_written() {
    let tool = Tool::new("sign-exists");
    let (id, key) = new_key(Profile::Strict);
    let a = write(&tool, "a", b"a");
    write(&tool, "b", b"b");
    write(&tool, "b.pqsig", b"old");
    let out = sign(&tool, &key, &["a", "b"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("b.pqsig already exists"), "{err}");
    assert!(err.contains("--force"), "{err}");
    assert!(!tool.dir().join("a.pqsig").exists());
    assert_eq!(std::fs::read(tool.dir().join("b.pqsig")).unwrap(), b"old");

    let out = sign(&tool, &key, &["--force", "a", "b"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    verify(&tool.dir().join("a.pqsig"), &a, id, b"a", None);
    verify(
        &tool.dir().join("b.pqsig"),
        &tool.dir().join("b"),
        id,
        b"b",
        None,
    );
    assert!(temporaries(tool.dir()).is_empty());
}

#[test]
fn colliding_outputs_are_refused() {
    let tool = Tool::new("sign-collide");
    let (_, key) = new_key(Profile::Strict);
    write(&tool, "x/app", b"1");
    write(&tool, "y/app", b"2");
    write(&tool, "z", b"3");
    write(&tool, "z.pqsig", b"not a signature");
    std::fs::create_dir_all(tool.dir().join("out")).unwrap();
    for args in [
        &["--out-dir", "out", "x/app", "y/app"][..],
        &["z", "./z"][..],
        // z's output is z.pqsig, which is also an input.
        &["--force", "z", "z.pqsig"][..],
    ] {
        let out = sign(&tool, &key, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(
            stderr(&out).contains("same signature file"),
            "{}",
            stderr(&out)
        );
    }
    assert_eq!(
        std::fs::read_dir(tool.dir().join("out")).unwrap().count(),
        0
    );
    assert_eq!(
        std::fs::read(tool.dir().join("z.pqsig")).unwrap(),
        b"not a signature"
    );
}

#[test]
fn inputs_must_be_regular_files() {
    let tool = Tool::new("sign-not-file");
    let (_, key) = new_key(Profile::Strict);
    write(&tool, "a", b"a");
    std::fs::create_dir_all(tool.dir().join("dir")).unwrap();
    let out = sign(&tool, &key, &["a", "dir"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("dir is not a regular file"));
    let out = sign(&tool, &key, &["a", "missing"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("missing"));
    assert!(!tool.dir().join("a.pqsig").exists());
}

#[cfg(unix)]
#[test]
fn fifo_input_is_rejected_without_blocking() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let run_timed = |mut cmd: Command| -> Output {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if child.try_wait().unwrap().is_some() {
                return child.wait_with_output().unwrap();
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("pqvcs-sign sign timed out (blocked on FIFO?)");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    let tool = Tool::new("sign-fifo");
    let (_, key) = new_key(Profile::Strict);
    write(&tool, "a", b"a");
    let fifo = tool.dir().join("pipe.fifo");
    let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(status.success(), "mkfifo failed");
    std::os::unix::fs::symlink(&fifo, tool.dir().join("fifo-link")).unwrap();

    let mut cmd = tool.command(["sign", "a", "pipe.fifo"]);
    cmd.env("PQVCS_SIGNING_KEY", &key);
    let out = run_timed(cmd);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("pipe.fifo is not a regular file"),
        "{}",
        stderr(&out)
    );
    assert!(!tool.dir().join("a.pqsig").exists());

    let mut cmd = tool.command(["--json", "sign", "pipe.fifo"]);
    cmd.env("PQVCS_SIGNING_KEY", &key);
    let out = run_timed(cmd);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("\"kind\":\"not_regular_file\""),
        "{}",
        stderr(&out)
    );

    let mut cmd = tool.command(["sign", "fifo-link"]);
    cmd.env("PQVCS_SIGNING_KEY", &key);
    let out = run_timed(cmd);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("fifo-link is not a regular file"),
        "{}",
        stderr(&out)
    );
}

#[cfg(unix)]
#[test]
fn a_symlink_to_a_file_is_signed_under_its_own_name() {
    let tool = Tool::new("sign-symlink");
    let (id, key) = new_key(Profile::Strict);
    let target = write(&tool, "real", b"bytes");
    std::os::unix::fs::symlink(&target, tool.dir().join("link")).unwrap();
    let out = sign(&tool, &key, &["link"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    verify(&tool.dir().join("link.pqsig"), &target, id, b"link", None);
}

#[test]
fn a_file_named_like_a_flag_is_signed_after_double_dash() {
    let tool = Tool::new("sign-dash");
    let (id, key) = new_key(Profile::Strict);
    let f = write(&tool, "-x", b"dash");
    let out = sign(&tool, &key, &["--", "-x"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    verify(&tool.dir().join("-x.pqsig"), &f, id, b"-x", None);
}

#[test]
fn tag_prints_the_upload_command_with_double_dash_and_quoting() {
    let tool = Tool::new("sign-tag");
    let (_, key) = new_key(Profile::Strict);
    write(&tool, "my file.txt", b"1");
    write(&tool, "b.txt", b"2");
    let out = sign(&tool, &key, &["--tag", "v1.0", "my file.txt", "b.txt"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("\n  gh release upload -- v1.0 'my file.txt.pqsig' b.txt.pqsig\n")
    );
}

#[test]
fn ci_without_a_key_signs_nothing() {
    let tool = Tool::new("sign-ci");
    write(&tool, "a", b"a");
    let out = tool.command(["sign", "a"]).env("CI", "1").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("setup-ci"));
    assert!(!tool.dir().join("a.pqsig").exists());
    assert!(!tool.xdg_data_home().join("pqvcs-sign").exists());
}

#[test]
fn the_laptop_key_signs_when_no_key_is_given() {
    let tool = Tool::new("sign-laptop");
    let f = write(&tool, "a", b"a");
    let out = tool.run(["sign", "a"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("Created a laptop signing key"));
    let key = tool.run(["key"]);
    let id_hex = stdout(&key)
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned();
    assert!(stdout(&out).contains(&format!("  key {id_hex}\n")));
    let id = KeyId::from_slice(&hex::decode(id_hex).unwrap()).unwrap();
    verify(&tool.dir().join("a.pqsig"), &f, id, b"a", None);
}

#[test]
fn a_profile_other_than_the_key_s_is_refused() {
    let tool = Tool::new("sign-profile");
    let (_, key) = new_key(Profile::Strict);
    write(&tool, "a", b"a");
    let out = sign(&tool, &key, &["--profile", "default", "a"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("fixed"));
    assert!(!tool.dir().join("a.pqsig").exists());
}

/// A failure part-way leaves no `.pqsig` (and no temporary file) for the
/// input that failed, and lists what was signed and what was not.
///
/// When the tests run as a user who can read a mode-000 file (root), this
/// test can't force its failure; the next test forces one that nobody can
/// get around, so that case is still covered.
#[cfg(unix)]
#[test]
fn a_forced_failure_leaves_no_signature_behind() {
    use std::os::unix::fs::PermissionsExt;
    let tool = Tool::new("sign-fail");
    let (id, key) = new_key(Profile::Strict);
    let a = write(&tool, "a", b"a");
    let b = write(&tool, "b", b"b");
    write(&tool, "c", b"c");
    std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&b).is_ok() {
        eprintln!(
            "skipped: running with permission to read a mode-000 file (root?); \
             a_failure_while_verifying_leaves_no_signature_behind covers it"
        );
        return;
    }
    let out = sign(&tool, &key, &["a", "b", "c"]);
    std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_failed_on_b(&tool, &out, id, &a);
}

/// The same failure part-way for every user, root included: `b` links to
/// `/proc/sys/kernel/random/uuid`, a regular file whose content changes on
/// each read, so the signature `sign` wrote fails its check against the
/// second read (Requirement 8.6) and is removed.
#[cfg(target_os = "linux")]
#[test]
fn a_failure_while_verifying_leaves_no_signature_behind() {
    let tool = Tool::new("sign-fail-verify");
    let (id, key) = new_key(Profile::Strict);
    let a = write(&tool, "a", b"a");
    std::os::unix::fs::symlink("/proc/sys/kernel/random/uuid", tool.dir().join("b")).unwrap();
    write(&tool, "c", b"c");
    let out = sign(&tool, &key, &["a", "b", "c"]);
    assert_failed_on_b(&tool, &out, id, &a);
}

/// `sign a b c` failed on `b`: `a` is signed, `b` and `c` are not, and the
/// lists say so.
#[cfg(unix)]
fn assert_failed_on_b(tool: &Tool, out: &Output, id: KeyId, a: &Path) {
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(out);
    assert!(err.contains("could not sign b"), "{err}");
    assert!(
        err.contains("signed:\n  a\nnot signed:\n  b\n  c\n"),
        "{err}"
    );
    verify(&tool.dir().join("a.pqsig"), a, id, b"a", None);
    assert!(!tool.dir().join("b.pqsig").exists());
    assert!(!tool.dir().join("c.pqsig").exists());
    assert!(temporaries(tool.dir()).is_empty());
}

/// Task 5.3's race through the CLI: a `.pqsig` that appears after the
/// existence check is never replaced without `--force` (Requirement 8.5).
///
/// The test waits for `sign`'s temporary file, which exists only after the
/// check, and then creates the `.pqsig` itself with `create_new`, while the
/// tool syncs and verifies what it wrote (a second full read of the
/// artifact). Sparse artifacts make that read take a while without using
/// disk. If the tool still moves its file into place first, which the test
/// sees as `create_new` failing, it tries again with a bigger artifact.
#[test]
fn a_signature_created_after_the_check_is_left_untouched_by_the_cli() {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::process::Stdio;

    let tool = Tool::new("sign-race-cli");
    let (id, key) = new_key(Profile::Strict);
    let artifact = tool.dir().join("big");
    let out_path = tool.dir().join("big.pqsig");
    let theirs = b"someone else's file";
    for mib in [32u64, 128, 512] {
        let _ = std::fs::remove_file(&out_path);
        std::fs::File::create(&artifact)
            .unwrap()
            .set_len(mib << 20)
            .unwrap();
        let mut child = tool
            .command(["sign", "big"])
            .env("PQVCS_SIGNING_KEY", &key)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // None: still waiting for the temporary file; Some(true): we made
        // the .pqsig first; Some(false): the tool had already placed its own.
        let mut created_first = None;
        while child.try_wait().unwrap().is_none() {
            if created_first.is_none() && !temporaries(tool.dir()).is_empty() {
                let made = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&out_path);
                created_first = Some(made.map(|mut f| f.write_all(theirs).unwrap()).is_ok());
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let out = child.wait_with_output().unwrap();
        if created_first == Some(true) {
            assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
            let err = stderr(&out);
            assert!(err.contains("big.pqsig already exists"), "{err}");
            assert_eq!(std::fs::read(&out_path).unwrap(), theirs);
            assert!(temporaries(tool.dir()).is_empty());
            return;
        }
        // The tool won this time: its signature is in place and valid.
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        verify(&out_path, &artifact, id, b"big", None);
    }
    panic!("sign placed its file before the test could create one, at every size");
}

#[test]
fn batch_sign_32_composite_artifacts_in_shared_out_dir() {
    let tool = Tool::new("sign-batch-32");
    let (id, key) = new_key(Profile::Default);
    let out_dir = tool.dir().join("sigs");
    std::fs::create_dir_all(&out_dir).unwrap();

    let mut names = Vec::with_capacity(32);
    let mut paths = Vec::with_capacity(32);
    for idx in 0..32usize {
        let name = format!("release-{idx:02}.tar.gz");
        let payload = vec![u8::try_from(idx).unwrap(); 64 * 1024];
        let path = write(&tool, &name, &payload);
        names.push(name);
        paths.push(path);
    }

    let mut cli_args: Vec<&str> = Vec::with_capacity(34);
    cli_args.push("--out-dir");
    cli_args.push("sigs");
    for name in &names {
        cli_args.push(name.as_str());
    }
    let out = sign(&tool, &key, &cli_args);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let stdout_text = String::from_utf8(out.stdout).unwrap();
    let signed_lines: Vec<&str> = stdout_text
        .lines()
        .filter_map(|line| line.strip_prefix("signed "))
        .collect();
    assert_eq!(signed_lines, names);

    for (name, path) in names.iter().zip(&paths) {
        let sig_path = out_dir.join(format!("{name}.pqsig"));
        verify(&sig_path, path, id, name.as_bytes(), None);
    }
    assert!(temporaries(&out_dir).is_empty());
}
