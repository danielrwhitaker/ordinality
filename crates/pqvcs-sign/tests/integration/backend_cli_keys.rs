//! Key selection and the Key_Store (Requirements 2.11, 3, 4.6, 4.7, 11.2).
//! Task 5.1.
//!
//! Every run goes through [`common::Tool`], which points `HOME`,
//! `XDG_DATA_HOME` and `LOCALAPPDATA` into a test directory and removes
//! `PQVCS_SIGNING_KEY`, `PQVCS_SIGN_KEY_DIR` and `CI`, so the real user's key
//! directory is never touched.

use crate::common;

use std::path::{Path, PathBuf};
use std::process::Output;

use common::Tool;
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

/// The Key_ID from `pqvcs-sign key` output.
fn key_id(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(0), "{}", stderr(out));
    let text = stdout(out);
    let line = text.lines().find(|l| l.starts_with("key ")).unwrap();
    let id = line.split_whitespace().nth(1).unwrap().to_owned();
    assert_eq!(id.len(), 96);
    id
}

/// The `profile` line's value from `pqvcs-sign key` output.
fn profile_line(out: &Output) -> String {
    let text = stdout(out);
    let line = text.lines().find(|l| l.starts_with("profile ")).unwrap();
    line.trim_start_matches("profile").trim().to_owned()
}

/// The Key_Store the tool uses when `PQVCS_SIGN_KEY_DIR` is unset.
fn default_store(tool: &Tool) -> PathBuf {
    if cfg!(windows) {
        tool.local_app_data().join("pqvcs-sign")
    } else {
        tool.xdg_data_home().join("pqvcs-sign")
    }
}

/// A fresh exportable key's Key_ID (lowercase hex) and Secret_Key_Text.
fn new_key(profile: Profile) -> (String, String) {
    let (pair, secret) = KeyPair::generate_exportable(profile).unwrap();
    (
        hex::encode(pair.key_id().as_bytes()),
        secret.to_text().unwrap().as_str().to_owned(),
    )
}

/// Writes a file readable by its owner only.
fn write_private(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    set_mode(path, 0o600);
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

#[test]
fn creates_a_laptop_key_once_and_keeps_using_it() {
    let tool = Tool::new("keys-create");
    let first = tool.run(["key"]);
    let id = key_id(&first);
    let note = stderr(&first);
    assert!(
        note.contains(&format!("Created a laptop signing key {id}")),
        "{note}"
    );
    assert!(note.contains("Publish this Key_ID"), "{note}");
    let path = default_store(&tool).join("signing-key");
    assert!(stdout(&first).contains(&format!("laptop key {}", path.display())));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("pqvcs-secret-key-v1:") && text.ends_with('\n'));
    assert_eq!(text.matches('\n').count(), 1);

    let second = tool.run(["key"]);
    assert_eq!(key_id(&second), id);
    assert!(!stderr(&second).contains("Created"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    // Only the key file (and on Unix, its durability confirmation marker) is left in the Key_Store.
    let mut names: Vec<_> = std::fs::read_dir(default_store(&tool))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    let mut expected = vec![std::ffi::OsString::from("signing-key")];
    #[cfg(unix)]
    expected.push(std::ffi::OsString::from(
        pqvcs_keystore::durability_marker_name("signing-key"),
    ));
    expected.sort();
    assert_eq!(names, expected);
}

#[test]
fn default_profile_key_uses_the_build_composite_algorithm() {
    let tool = Tool::new("keys-default-profile");
    let out = tool.run(["key"]);
    let expected = if cfg!(feature = "mldsa-context") {
        "default (id-MLDSA87-ECDSA-P384-SHA512)"
    } else {
        "default (pqvcs-interim-MLDSA87-ECDSA-P384-SHA512)"
    };
    assert_eq!(profile_line(&out), expected);
}

#[cfg(not(feature = "mldsa-context"))]
#[test]
fn interim_build_says_so_next_to_a_new_key_id() {
    let tool = Tool::new("keys-interim-note");
    let out = tool.run(["key"]);
    key_id(&out);
    let note = stderr(&out);
    assert!(note.contains("interim build"), "{note}");
    assert!(
        note.contains("pqvcs-interim-MLDSA87-ECDSA-P384-SHA512"),
        "{note}"
    );
}

#[cfg(not(feature = "mldsa-context"))]
fn rfc10073_composite_secret_text() -> String {
    use pqvcs_kernel_primitives::crypto::{PublicKey, SigAlgorithm};
    use pqvcs_kernel_primitives::encoding::{DomainTag, Encoder};

    let vectors =
        include_str!("../../../pqvcs-kernel/vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt");
    let field = |name: &str| {
        let line = vectors
            .lines()
            .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
            .unwrap();
        hex::decode(line.split_once(" = ").unwrap().1).unwrap()
    };
    let public = field("pk");
    let private = field("sk");
    let alg = SigAlgorithm::CompositeMlDsa87EcdsaP384;
    let key_id = PublicKey::from_encoded(alg, &public).unwrap().key_id();
    let mut e = Encoder::new(DomainTag::SECRET_KEY);
    e.bytes(alg.id());
    e.bytes(&private);
    e.bytes(key_id.as_bytes());
    format!("pqvcs-secret-key-v1:{}", hex::encode(e.finish().unwrap()))
}

#[cfg(not(feature = "mldsa-context"))]
#[test]
fn an_rfc_bound_laptop_key_gets_the_default_build_message_in_an_interim_build() {
    let tool = Tool::new("keys-rfc-bound-interim");
    let dir = default_store(&tool);
    std::fs::create_dir_all(&dir).unwrap();
    set_mode(&dir, 0o700);
    let file = dir.join("signing-key");
    let bytes = format!("{}\n", rfc10073_composite_secret_text()).into_bytes();
    write_private(&file, &bytes);

    let out = tool.run(["key"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("RFC 10073"), "{err}");
    assert!(err.contains("use a default build"), "{err}");
    assert!(!err.contains("damaged or incomplete"), "{err}");
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
}

#[test]
fn strict_profile_on_creation() {
    let tool = Tool::new("keys-strict");
    let out = tool.run(["key", "--profile", "strict"]);
    let id = key_id(&out);
    assert_eq!(profile_line(&out), "strict (ML-DSA-87)");
    // Later runs without --profile use the same strict key.
    let again = tool.run(["key"]);
    assert_eq!(key_id(&again), id);
    assert_eq!(profile_line(&again), "strict (ML-DSA-87)");
}

#[test]
fn a_different_profile_is_refused_for_an_existing_key() {
    let tool = Tool::new("keys-profile-fixed");
    let id = key_id(&tool.run(["key"]));
    let path = default_store(&tool).join("signing-key");
    let before = std::fs::read(&path).unwrap();

    let out = tool.run(["key", "--profile", "strict"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("fixed"), "{err}");
    assert!(err.contains("--key-file"), "{err}");
    assert!(err.contains("keygen"), "{err}");
    assert_eq!(std::fs::read(&path).unwrap(), before);

    assert_eq!(key_id(&tool.run(["key", "--profile", "default"])), id);
}

#[test]
fn key_dir_variable_comes_first() {
    let tool = Tool::new("keys-dir-var");
    let dir = tool.dir().join("custom").join("keys");
    let out = tool
        .command(["key"])
        .env("PQVCS_SIGN_KEY_DIR", &dir)
        .output()
        .unwrap();
    key_id(&out);
    assert!(dir.join("signing-key").is_file());
    assert!(!default_store(&tool).exists());
}

#[cfg(not(windows))]
#[test]
fn xdg_data_home_is_used() {
    let tool = Tool::new("keys-xdg");
    key_id(&tool.run(["key"]));
    assert!(tool
        .xdg_data_home()
        .join("pqvcs-sign/signing-key")
        .is_file());
    assert!(!tool.home().join(".local").exists());
}

#[cfg(not(windows))]
#[test]
fn home_local_share_when_xdg_data_home_is_unset_or_empty() {
    for xdg in [None, Some("")] {
        let tool = Tool::new("keys-home");
        let mut cmd = tool.command(["key"]);
        match xdg {
            None => cmd.env_remove("XDG_DATA_HOME"),
            Some(v) => cmd.env("XDG_DATA_HOME", v),
        };
        key_id(&cmd.output().unwrap());
        assert!(tool
            .home()
            .join(".local/share/pqvcs-sign/signing-key")
            .is_file());
    }
}

#[cfg(windows)]
#[test]
fn local_app_data_is_used() {
    let tool = Tool::new("keys-localappdata");
    key_id(&tool.run(["key"]));
    assert!(tool
        .local_app_data()
        .join("pqvcs-sign")
        .join("signing-key")
        .is_file());
    assert!(!tool.xdg_data_home().join("pqvcs-sign").exists());
}

#[test]
fn no_location_is_an_error() {
    let tool = Tool::new("keys-no-location");
    let out = tool
        .command(["key"])
        .env_remove("HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("LOCALAPPDATA")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("PQVCS_SIGN_KEY_DIR"));
}

#[cfg(unix)]
#[test]
fn unix_modes_on_creation() {
    use std::os::unix::fs::PermissionsExt;
    let tool = Tool::new("keys-modes");
    key_id(&tool.run(["key"]));
    let dir = default_store(&tool);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("signing-key")), 0o600);
}

#[cfg(unix)]
#[test]
fn group_or_world_access_is_refused_on_load() {
    let tool = Tool::new("keys-bad-modes");
    key_id(&tool.run(["key"]));
    let dir = default_store(&tool);
    let file = dir.join("signing-key");
    let before = std::fs::read(&file).unwrap();
    for (path, mode) in [(&file, 0o640), (&file, 0o604), (&dir, 0o750)] {
        set_mode(path, mode);
        let out = tool.run(["key"]);
        assert_eq!(out.status.code(), Some(1), "mode {mode:o}");
        let err = stderr(&out);
        assert!(err.contains(&path.display().to_string()), "{err}");
        assert!(err.contains("group or others"), "{err}");
        set_mode(path, if path == &dir { 0o700 } else { 0o600 });
        assert_eq!(std::fs::read(&file).unwrap(), before);
    }
    key_id(&tool.run(["key"]));
}

#[cfg(unix)]
#[test]
fn a_group_readable_key_file_is_refused() {
    let tool = Tool::new("keys-bad-file-mode");
    let (_, text) = new_key(Profile::Strict);
    let file = tool.dir().join("ci-key");
    write_private(&file, text.as_bytes());
    set_mode(&file, 0o644);
    let out = tool
        .command(["key", "--key-file"])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("group or others"));
}

#[test]
fn ci_without_a_key_creates_nothing() {
    let tool = Tool::new("keys-ci");
    let out = tool.command(["key"]).env("CI", "true").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("setup-ci"), "{err}");
    assert!(err.contains("PQVCS_SIGNING_KEY"), "{err}");
    assert!(!default_store(&tool).join("signing-key").exists());
}

#[test]
fn ci_set_but_empty_does_not_block_creation() {
    let tool = Tool::new("keys-ci-empty");
    key_id(&tool.command(["key"]).env("CI", "").output().unwrap());
}

#[test]
fn ci_uses_an_existing_laptop_key() {
    let tool = Tool::new("keys-ci-existing");
    let id = key_id(&tool.run(["key"]));
    let out = tool.command(["key"]).env("CI", "true").output().unwrap();
    assert_eq!(key_id(&out), id);
}

#[test]
fn a_damaged_key_file_is_reported_and_left_alone() {
    let (_, good) = new_key(Profile::Strict);
    let mut flipped_framing = good.clone().into_bytes();
    let tag_pos = "pqvcs-secret-key-v1:".len();
    flipped_framing[tag_pos] = if flipped_framing[tag_pos] == b'0' {
        b'1'
    } else {
        b'0'
    };
    let mut flipped_key_id = good.clone().into_bytes();
    let last = flipped_key_id.len() - 1;
    flipped_key_id[last] = if flipped_key_id[last] == b'0' {
        b'1'
    } else {
        b'0'
    };
    let metadata_cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"pqvcs-secret-key-v1:zz\n".to_vec(),
        good.as_bytes()[..good.len() / 2].to_vec(),
        flipped_framing,
        vec![0xff; 40],
        vec![b'a'; 600],
    ];
    for bytes in metadata_cases {
        let tool = Tool::new("keys-damaged");
        let dir = default_store(&tool);
        std::fs::create_dir_all(&dir).unwrap();
        set_mode(&dir, 0o700);
        let file = dir.join("signing-key");
        write_private(&file, &bytes);
        let out = tool.run(["key"]);
        assert_eq!(out.status.code(), Some(1));
        let err = stderr(&out);
        assert!(err.contains(&file.display().to_string()), "{err}");
        assert!(err.contains("damaged or incomplete"), "{err}");
        assert!(err.contains("delete it"), "{err}");
        assert!(!err.contains(&good), "{err}");
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }

    // Tampered Key_ID with valid framing is caught by full key-pair validation on `sign`.
    let tool = Tool::new("keys-damaged-id");
    let dir = default_store(&tool);
    std::fs::create_dir_all(&dir).unwrap();
    set_mode(&dir, 0o700);
    let file = dir.join("signing-key");
    write_private(&file, &flipped_key_id);
    let artifact = tool.dir().join("artifact.bin");
    std::fs::write(&artifact, b"hello").unwrap();
    let out = tool.command(["sign"]).arg(&artifact).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains(&file.display().to_string()), "{err}");
    assert!(err.contains("damaged or incomplete"), "{err}");
    assert!(err.contains("delete it"), "{err}");
    assert!(!err.contains(&good), "{err}");
    assert_eq!(std::fs::read(&file).unwrap(), flipped_key_id);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
}

#[test]
fn selection_order_is_key_file_then_environment_then_laptop_key() {
    let tool = Tool::new("keys-order");
    let laptop = key_id(&tool.run(["key"]));
    let (env_id, env_text) = new_key(Profile::Default);
    let (file_id, file_text) = new_key(Profile::Strict);
    let file = tool.dir().join("ci-key");
    write_private(&file, format!("{file_text}\r\n").as_bytes());

    let out = tool
        .command(["key", "--key-file"])
        .arg(&file)
        .env("PQVCS_SIGNING_KEY", &env_text)
        .output()
        .unwrap();
    assert_eq!(key_id(&out), file_id);
    assert!(stdout(&out).contains("source   key file"));

    let out = tool
        .command(["key"])
        .env("PQVCS_SIGNING_KEY", &env_text)
        .output()
        .unwrap();
    assert_eq!(key_id(&out), env_id);
    assert!(stdout(&out).contains("source   PQVCS_SIGNING_KEY"));

    assert_eq!(key_id(&tool.run(["key"])), laptop);
}

#[test]
fn an_empty_or_invalid_environment_key_never_falls_back() {
    let (_, good) = new_key(Profile::Strict);
    let mut bad_framing = good.clone().into_bytes();
    let tag_pos = "pqvcs-secret-key-v1:".len();
    bad_framing[tag_pos] = if bad_framing[tag_pos] == b'a' {
        b'b'
    } else {
        b'a'
    };
    let bad_framing = String::from_utf8(bad_framing).unwrap();
    let mut bad_key_id = good.clone().into_bytes();
    let i = bad_key_id.len() - 3;
    bad_key_id[i] = if bad_key_id[i] == b'a' { b'b' } else { b'a' };
    let bad_key_id = String::from_utf8(bad_key_id).unwrap();
    let upper = good.to_uppercase();
    for value in ["", bad_framing.as_str(), upper.as_str(), "not a key"] {
        let tool = Tool::new("keys-env-bad");
        let out = tool
            .command(["key"])
            .env("PQVCS_SIGNING_KEY", value)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{value:?}");
        let err = stderr(&out);
        assert!(err.contains("secret key error"), "{err}");
        assert!(err.contains("PQVCS_SIGNING_KEY"), "{err}");
        assert!(!err.contains(&good) && !err.contains(&bad_framing), "{err}");
        assert!(!stdout(&out).contains(&bad_framing));
        // No laptop key was created or used instead.
        assert!(!default_store(&tool).exists());
    }

    // Tampered Key_ID with valid framing is caught by full key-pair validation on `sign`.
    let tool = Tool::new("keys-env-bad-id");
    let artifact = tool.dir().join("artifact.bin");
    std::fs::write(&artifact, b"hello").unwrap();
    let out = tool
        .command(["sign"])
        .arg(&artifact)
        .env("PQVCS_SIGNING_KEY", &bad_key_id)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("secret key error"), "{err}");
    assert!(err.contains("PQVCS_SIGNING_KEY"), "{err}");
    assert!(!err.contains(&good) && !err.contains(&bad_key_id), "{err}");
    assert!(!stdout(&out).contains(&bad_key_id));
    assert!(!default_store(&tool).exists());
}

#[test]
fn an_unreadable_or_invalid_key_file_never_falls_back() {
    let tool = Tool::new("keys-file-bad");
    key_id(&tool.run(["key"]));
    let missing = tool.dir().join("no-such-key");
    let invalid = tool.dir().join("invalid-key");
    write_private(&invalid, b"pqvcs-secret-key-v1:00\n");
    let large = tool.dir().join("large-key");
    write_private(&large, &[b'0'; 513]);
    for (path, expect) in [
        (&missing, "no-such-key"),
        (&invalid, "secret key error"),
        (&large, "larger than 512 bytes"),
    ] {
        let out = tool
            .command(["key", "--key-file"])
            .arg(path)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let err = stderr(&out);
        assert!(err.contains(expect), "{err}");
        assert!(stdout(&out).is_empty());
    }
}

#[test]
fn concurrent_first_runs_agree_on_one_key() {
    let tool = Tool::new("keys-race");
    let children: Vec<_> = (0..8)
        .map(|_| {
            tool.command(["key"])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let ids: Vec<String> = children
        .into_iter()
        .map(|c| key_id(&c.wait_with_output().unwrap()))
        .collect();
    assert!(ids.iter().all(|id| id == &ids[0]), "{ids:?}");
    assert_eq!(key_id(&tool.run(["key"])), ids[0]);
    let mut names: Vec<_> = std::fs::read_dir(default_store(&tool))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    let mut expected = vec![std::ffi::OsString::from("signing-key")];
    #[cfg(unix)]
    expected.push(std::ffi::OsString::from(
        pqvcs_keystore::durability_marker_name("signing-key"),
    ));
    expected.sort();
    assert_eq!(names, expected);
}

#[cfg(unix)]
#[test]
fn symlinked_key_file_and_store_are_refused_and_home_override_succeeds() {
    let tool = Tool::new("keys-nofollow-euid");
    let (expected_id, text) = new_key(Profile::Strict);
    let real_key = tool.dir().join("real-key");
    write_private(&real_key, text.as_bytes());

    let symlink_key = tool.dir().join("symlink-key");
    std::os::unix::fs::symlink(&real_key, &symlink_key).unwrap();
    let out = tool
        .command(["key", "--key-file"])
        .arg(&symlink_key)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).is_empty());
    assert!(!stderr(&out).contains(&text));

    let symlink_store = tool.dir().join("symlink-store");
    std::fs::create_dir(&symlink_store).unwrap();
    set_mode(&symlink_store, 0o700);
    std::os::unix::fs::symlink(&real_key, symlink_store.join("signing-key")).unwrap();
    let out = tool
        .command(["key"])
        .env("PQVCS_SIGN_KEY_DIR", &symlink_store)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).is_empty());
    assert!(!stderr(&out).contains(&text));

    let real_store = tool.dir().join("real-store");
    std::fs::create_dir(&real_store).unwrap();
    set_mode(&real_store, 0o700);
    write_private(&real_store.join("signing-key"), text.as_bytes());
    let link_store = tool.dir().join("link-store");
    std::os::unix::fs::symlink(&real_store, &link_store).unwrap();
    let out = tool
        .command(["key"])
        .env("PQVCS_SIGN_KEY_DIR", &link_store)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).is_empty());
    assert!(!stderr(&out).contains(&text));

    let out = tool
        .command(["key", "--key-file"])
        .arg(&real_key)
        .env("HOME", "/")
        .output()
        .unwrap();
    assert_eq!(key_id(&out), expected_id);
}
