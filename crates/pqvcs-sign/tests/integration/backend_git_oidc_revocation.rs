//! End-to-end integration tests for `git-signer`, `key revoke`, `key rotate`,
//! `--revocation-file`, and offline OIDC attestation/verification.

use std::fs;
use std::io::Write;
use std::process::Stdio;

use crate::common::Tool;

fn extract_key_id(keygen_stdout: &str) -> String {
    keygen_stdout
        .lines()
        .find_map(|line| line.strip_prefix("Created CI signing key "))
        .and_then(|rest| rest.split_whitespace().next())
        .expect("keygen output should contain Key_ID")
        .to_owned()
}

#[test]
fn key_revoke_and_verify_revocation_file_rejects_revoked_key() {
    let tool = Tool::new("key-revoke");
    let key_path = tool.dir().join("ci.key");
    let manifest_path = tool.dir().join("revocations.json");
    let artifact = tool.dir().join("release.tar.gz");
    fs::write(&artifact, b"release payload bytes").unwrap();

    let keygen = tool.run([
        "keygen",
        "--profile",
        "default",
        "--out",
        key_path.to_str().unwrap(),
    ]);
    assert!(
        keygen.status.success(),
        "{:?}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let key_id = extract_key_id(&String::from_utf8_lossy(&keygen.stdout));

    let sign = tool.run([
        "sign",
        "--key-file",
        key_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        sign.status.success(),
        "{:?}",
        String::from_utf8_lossy(&sign.stderr)
    );

    // Before revocation, verification passes.
    let ok = tool.run(["verify", "--key", &key_id, artifact.to_str().unwrap()]);
    assert!(
        ok.status.success(),
        "{:?}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Revoke the key and emit a signed revocation manifest.
    let revoke = tool.run([
        "key",
        "revoke",
        "--key-file",
        key_path.to_str().unwrap(),
        "--reason",
        "key_compromise",
        "--out",
        manifest_path.to_str().unwrap(),
    ]);
    assert!(
        revoke.status.success(),
        "{:?}",
        String::from_utf8_lossy(&revoke.stderr)
    );
    assert!(manifest_path.is_file());

    // Verification with --revocation-file must fail with exit code 1 and a clear message.
    let rejected = tool.run([
        "verify",
        "--key",
        &key_id,
        "--revocation-file",
        manifest_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(rejected.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(stderr.contains("key revoked"), "stderr={stderr}");
    assert!(stderr.contains(&key_id), "stderr={stderr}");
    assert!(stderr.contains("key_compromise"), "stderr={stderr}");

    // JSON mode must emit stable kind "key_revoked".
    let rejected_json = tool.run([
        "--json",
        "verify",
        "--key",
        &key_id,
        "--revocation-file",
        manifest_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(rejected_json.status.code(), Some(1));
    let stderr_json = String::from_utf8_lossy(&rejected_json.stderr);
    assert!(
        stderr_json.contains("\"kind\":\"key_revoked\""),
        "stderr={stderr_json}"
    );

    // Tampering with the revocation manifest fails closed as a manifest error.
    let bad_manifest = tool.dir().join("tampered-revocations.json");
    let raw = fs::read_to_string(&manifest_path).unwrap();
    fs::write(
        &bad_manifest,
        raw.replace("key_compromise", "tampered_reason"),
    )
    .unwrap();
    let tampered = tool.run([
        "verify",
        "--key",
        &key_id,
        "--revocation-file",
        bad_manifest.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(tampered.status.code(), Some(1));
    let tampered_err = String::from_utf8_lossy(&tampered.stderr);
    assert!(
        tampered_err.contains("revocation manifest"),
        "stderr={tampered_err}"
    );
}

#[test]
fn key_rotate_emits_new_key_and_signed_manifest_rejecting_old_key() {
    let tool = Tool::new("key-rotate");
    let old_key = tool.dir().join("old.key");
    let new_key = tool.dir().join("new.key");
    let manifest = tool.dir().join("rotation-manifest.json");
    let old_file = tool.dir().join("old-release.bin");
    let new_file = tool.dir().join("new-release.bin");
    fs::write(&old_file, b"old bytes").unwrap();
    fs::write(&new_file, b"new bytes").unwrap();

    let keygen = tool.run([
        "keygen",
        "--profile",
        "strict",
        "--out",
        old_key.to_str().unwrap(),
    ]);
    assert!(keygen.status.success());
    let old_id = extract_key_id(&String::from_utf8_lossy(&keygen.stdout));

    assert!(tool
        .run([
            "sign",
            "--key-file",
            old_key.to_str().unwrap(),
            old_file.to_str().unwrap()
        ])
        .status
        .success());

    let rotate = tool.run([
        "--json",
        "key",
        "rotate",
        "--key-file",
        old_key.to_str().unwrap(),
        "--new-key-out",
        new_key.to_str().unwrap(),
        "--manifest-out",
        manifest.to_str().unwrap(),
    ]);
    assert!(
        rotate.status.success(),
        "{:?}",
        String::from_utf8_lossy(&rotate.stderr)
    );
    let rotate_out = String::from_utf8_lossy(&rotate.stdout);
    assert!(
        rotate_out.contains("\"command\":\"key rotate\""),
        "stdout={rotate_out}"
    );
    assert!(rotate_out.contains(&old_id), "stdout={rotate_out}");

    let new_key_show = tool.run(["key", "--key-file", new_key.to_str().unwrap()]);
    assert!(new_key_show.status.success());
    let new_id = String::from_utf8_lossy(&new_key_show.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("key"))
        .unwrap()
        .trim()
        .to_owned();
    assert_ne!(old_id, new_id);

    assert!(tool
        .run([
            "sign",
            "--key-file",
            new_key.to_str().unwrap(),
            new_file.to_str().unwrap()
        ])
        .status
        .success());

    // Old key is rejected by the rotation manifest; new key passes.
    let old_verify = tool.run([
        "verify",
        "--key",
        &old_id,
        "--revocation-file",
        manifest.to_str().unwrap(),
        old_file.to_str().unwrap(),
    ]);
    assert_eq!(old_verify.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&old_verify.stderr).contains(&new_id));

    let new_verify = tool.run([
        "verify",
        "--key",
        &new_id,
        "--revocation-file",
        manifest.to_str().unwrap(),
        new_file.to_str().unwrap(),
    ]);
    assert!(
        new_verify.status.success(),
        "{:?}",
        String::from_utf8_lossy(&new_verify.stderr)
    );
}

#[test]
fn git_signer_direct_sign_and_verify_emits_gpg_status_lines() {
    for profile in ["default", "strict"] {
        let tool = Tool::new(&format!("git-signer-direct-{profile}"));
        let key_path = tool.dir().join("dev.key");
        let keygen = tool.run([
            "keygen",
            "--profile",
            profile,
            "--out",
            key_path.to_str().unwrap(),
        ]);
        assert!(keygen.status.success());
        let key_id = extract_key_id(&String::from_utf8_lossy(&keygen.stdout));

        let payload = b"tree 0000000000000000000000000000000000000000\nauthor Dev <dev@example.com> 1750000000 +0000\n\nhello\n";
        let mut child = tool
            .command([
                "git-signer",
                "--key-file",
                key_path.to_str().unwrap(),
                "--status-fd=2",
                "-bsau",
                "Dev <dev@example.com>",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(payload).unwrap();
        let sign_out = child.wait_with_output().unwrap();
        assert!(
            sign_out.status.success(),
            "{:?}",
            String::from_utf8_lossy(&sign_out.stderr)
        );
        let armored = String::from_utf8(sign_out.stdout).unwrap();
        assert!(armored.contains("-----BEGIN PGP SIGNATURE-----"));
        assert!(armored.contains("-----END PGP SIGNATURE-----"));
        let sign_status = String::from_utf8_lossy(&sign_out.stderr);
        assert!(
            sign_status.contains("[GNUPG:] SIG_CREATED"),
            "stderr={sign_status}"
        );

        let sig_file = tool.dir().join("commit.asc");
        fs::write(&sig_file, &armored).unwrap();

        let mut verify_child = tool
            .command([
                "git-signer",
                "--pin",
                &key_id,
                "--keyid-format=long",
                "--status-fd=1",
                "--verify",
                sig_file.to_str().unwrap(),
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        verify_child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload)
            .unwrap();
        let verify_out = verify_child.wait_with_output().unwrap();
        assert!(
            verify_out.status.success(),
            "{:?}",
            String::from_utf8_lossy(&verify_out.stderr)
        );
        let status_lines = String::from_utf8_lossy(&verify_out.stdout);
        assert!(
            status_lines.contains("[GNUPG:] NEWSIG"),
            "stdout={status_lines}"
        );
        assert!(
            status_lines.contains("[GNUPG:] GOODSIG"),
            "stdout={status_lines}"
        );
        assert!(
            status_lines.contains("[GNUPG:] VALIDSIG"),
            "stdout={status_lines}"
        );

        // Tampered payload emits BADSIG and fails.
        let mut bad_child = tool
            .command([
                "git-signer",
                "--pin",
                &key_id,
                "--status-fd=1",
                "--verify",
                sig_file.to_str().unwrap(),
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        bad_child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"tampered")
            .unwrap();
        let bad_out = bad_child.wait_with_output().unwrap();
        assert!(!bad_out.status.success());
        let bad_status = String::from_utf8_lossy(&bad_out.stdout);
        assert!(
            bad_status.contains("[GNUPG:] BADSIG"),
            "stdout={bad_status}"
        );
    }
}

#[cfg(unix)]
#[test]
fn git_commit_s_and_verify_commit_succeed_for_default_and_strict_profiles() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use crate::common::binary;

    if Command::new("git").arg("--version").output().is_err() {
        return;
    }

    for profile in ["default", "strict"] {
        let tool = Tool::new(&format!("git-commit-e2e-{profile}"));
        let key_path = tool.dir().join("git.key");
        let repo_dir = tool.dir().join("repo");
        let wrapper = tool.dir().join("pqvcs-git-signer.sh");
        fs::create_dir_all(&repo_dir).unwrap();

        let keygen = tool.run([
            "keygen",
            "--profile",
            profile,
            "--out",
            key_path.to_str().unwrap(),
        ]);
        assert!(keygen.status.success());
        let key_id = extract_key_id(&String::from_utf8_lossy(&keygen.stdout));

        let bin = binary();
        let script = format!(
            "#!/bin/sh\nexec '{}' git-signer --key-file '{}' --profile {} \"$@\"\n",
            bin.display(),
            key_path.display(),
            profile
        );
        fs::write(&wrapper, script).unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(Command::new("git")
            .args(["init", "-q", repo_dir.to_str().unwrap()])
            .status()
            .unwrap()
            .success());
        for (k, v) in [
            ("user.name", "PQ Dev"),
            ("user.email", "pqdev@example.com"),
            ("gpg.program", wrapper.to_str().unwrap()),
        ] {
            assert!(Command::new("git")
                .args(["-C", repo_dir.to_str().unwrap(), "config", k, v])
                .status()
                .unwrap()
                .success());
        }

        fs::write(repo_dir.join("README.md"), b"signed commit\n").unwrap();
        assert!(Command::new("git")
            .args(["-C", repo_dir.to_str().unwrap(), "add", "README.md"])
            .status()
            .unwrap()
            .success());

        let commit = Command::new("git")
            .args([
                "-C",
                repo_dir.to_str().unwrap(),
                "commit",
                "-S",
                "-m",
                "Signed PQ commit",
            ])
            .output()
            .unwrap();
        assert!(
            commit.status.success(),
            "git commit -S failed ({profile}): {}",
            String::from_utf8_lossy(&commit.stderr)
        );

        let verify = Command::new("git")
            .args(["-C", repo_dir.to_str().unwrap(), "verify-commit", "HEAD"])
            .env("PQVCS_GIT_ALLOWED_KEYS", &key_id)
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "git verify-commit HEAD failed ({profile}): {}",
            String::from_utf8_lossy(&verify.stderr)
        );
        let verify_stderr = String::from_utf8_lossy(&verify.stderr);
        assert!(
            verify_stderr.contains("Good signature"),
            "stderr={verify_stderr}"
        );
        assert!(verify_stderr.contains(profile), "stderr={verify_stderr}");

        // Annotated signed tag + verify-tag.
        let tag = Command::new("git")
            .args([
                "-C",
                repo_dir.to_str().unwrap(),
                "tag",
                "-s",
                "v1.0.0",
                "-m",
                "release",
            ])
            .output()
            .unwrap();
        assert!(
            tag.status.success(),
            "{}",
            String::from_utf8_lossy(&tag.stderr)
        );

        let verify_tag = Command::new("git")
            .args(["-C", repo_dir.to_str().unwrap(), "verify-tag", "v1.0.0"])
            .env("PQVCS_GIT_ALLOWED_KEYS", &key_id)
            .output()
            .unwrap();
        assert!(
            verify_tag.status.success(),
            "{}",
            String::from_utf8_lossy(&verify_tag.stderr)
        );
    }
}

#[test]
fn forged_third_party_revocation_fails_closed_until_authority_is_pinned() {
    let tool = Tool::new("revocation-signer-authz");
    let victim_key = tool.dir().join("victim.key");
    let attacker_key = tool.dir().join("attacker.key");
    let forged_manifest = tool.dir().join("forged-revocations.json");
    let artifact = tool.dir().join("release.bin");
    fs::write(&artifact, b"release payload bytes").unwrap();

    let victim_keygen = tool.run([
        "keygen",
        "--profile",
        "default",
        "--out",
        victim_key.to_str().unwrap(),
    ]);
    assert!(victim_keygen.status.success());
    let victim_id = extract_key_id(&String::from_utf8_lossy(&victim_keygen.stdout));

    let attacker_keygen = tool.run([
        "keygen",
        "--profile",
        "default",
        "--out",
        attacker_key.to_str().unwrap(),
    ]);
    assert!(attacker_keygen.status.success());
    let attacker_id = extract_key_id(&String::from_utf8_lossy(&attacker_keygen.stdout));

    // Victim signs an artifact and a git commit payload.
    assert!(tool
        .run([
            "sign",
            "--key-file",
            victim_key.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ])
        .status
        .success());

    let commit_payload =
        b"tree 0000000000000000000000000000000000000000\nauthor Victim <v@example.com> 1750000000 +0000\n\nrelease\n";
    let mut sign_child = tool
        .command([
            "git-signer",
            "--key-file",
            victim_key.to_str().unwrap(),
            "--status-fd=2",
            "-bsau",
            "Victim <v@example.com>",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    sign_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(commit_payload)
        .unwrap();
    let sign_out = sign_child.wait_with_output().unwrap();
    assert!(sign_out.status.success());
    let sig_file = tool.dir().join("commit.asc");
    fs::write(&sig_file, &sign_out.stdout).unwrap();

    // Attacker (or separate admin key) signs a revocation targeting victim_id.
    let forge = tool.run([
        "key",
        "revoke",
        "--key-file",
        attacker_key.to_str().unwrap(),
        "--target-key",
        &victim_id,
        "--replacement-key",
        &attacker_id,
        "--reason",
        "forged_revocation_canary",
        "--out",
        forged_manifest.to_str().unwrap(),
    ]);
    assert!(
        forge.status.success(),
        "{}",
        String::from_utf8_lossy(&forge.stderr)
    );

    // 1. `verify` without `--revocation-authority` must reject the manifest as unauthorized,
    //    NOT report "key revoked".
    let verify_forged = tool.run([
        "verify",
        "--key",
        &victim_id,
        "--revocation-file",
        forged_manifest.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(verify_forged.status.code(), Some(1));
    let verify_err = String::from_utf8_lossy(&verify_forged.stderr);
    assert!(
        verify_err.contains("revocation manifest"),
        "stderr={verify_err}"
    );
    assert!(
        verify_err.contains("unauthorized revocation signer"),
        "stderr={verify_err}"
    );
    assert!(!verify_err.contains("key revoked"), "stderr={verify_err}");

    // JSON mode must report revocation_manifest_error, not key_revoked.
    let verify_forged_json = tool.run([
        "--json",
        "verify",
        "--key",
        &victim_id,
        "--revocation-file",
        forged_manifest.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(verify_forged_json.status.code(), Some(1));
    let verify_json_err = String::from_utf8_lossy(&verify_forged_json.stderr);
    assert!(
        verify_json_err.contains("\"kind\":\"revocation_manifest_error\""),
        "stderr={verify_json_err}"
    );
    assert!(
        !verify_json_err.contains("\"kind\":\"key_revoked\""),
        "stderr={verify_json_err}"
    );

    // 2. `verify` WITH `--revocation-authority <ADMIN_ID>` trusts the authority entry
    //    and reports `key revoked`.
    let verify_pinned = tool.run([
        "verify",
        "--key",
        &victim_id,
        "--revocation-file",
        forged_manifest.to_str().unwrap(),
        "--revocation-authority",
        &attacker_id,
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(verify_pinned.status.code(), Some(1));
    let verify_pinned_err = String::from_utf8_lossy(&verify_pinned.stderr);
    assert!(
        verify_pinned_err.contains("key revoked"),
        "stderr={verify_pinned_err}"
    );
    assert!(
        verify_pinned_err.contains("forged_revocation_canary"),
        "stderr={verify_pinned_err}"
    );

    // 3. `git-signer --verify` without authority pinning must fail closed with
    //    revocation-manifest-error, NOT report "key revoked".
    let mut git_forged = tool
        .command([
            "git-signer",
            "--pin",
            &victim_id,
            "--revocation-file",
            forged_manifest.to_str().unwrap(),
            "--status-fd=1",
            "--verify",
            sig_file.to_str().unwrap(),
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    git_forged
        .stdin
        .as_mut()
        .unwrap()
        .write_all(commit_payload)
        .unwrap();
    let git_forged_out = git_forged.wait_with_output().unwrap();
    assert_eq!(git_forged_out.status.code(), Some(1));
    let git_forged_stdout = String::from_utf8_lossy(&git_forged_out.stdout);
    let git_forged_stderr = String::from_utf8_lossy(&git_forged_out.stderr);
    assert!(
        git_forged_stdout.contains("revocation-manifest-error"),
        "stdout={git_forged_stdout}"
    );
    assert!(
        git_forged_stderr.contains("unauthorized revocation signer"),
        "stderr={git_forged_stderr}"
    );
    assert!(
        !git_forged_stderr.contains("key revoked"),
        "stderr={git_forged_stderr}"
    );

    // 4. `git-signer --verify` WITH `--revocation-authority` accepts the authority entry
    //    and rejects the commit as `key revoked`.
    let mut git_pinned_flag = tool
        .command([
            "git-signer",
            "--pin",
            &victim_id,
            "--revocation-file",
            forged_manifest.to_str().unwrap(),
            "--revocation-authority",
            &attacker_id,
            "--status-fd=1",
            "--verify",
            sig_file.to_str().unwrap(),
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    git_pinned_flag
        .stdin
        .as_mut()
        .unwrap()
        .write_all(commit_payload)
        .unwrap();
    let git_pinned_flag_out = git_pinned_flag.wait_with_output().unwrap();
    assert_eq!(git_pinned_flag_out.status.code(), Some(1));
    let git_pinned_flag_stderr = String::from_utf8_lossy(&git_pinned_flag_out.stderr);
    assert!(
        git_pinned_flag_stderr.contains("key revoked"),
        "stderr={git_pinned_flag_stderr}"
    );

    // 5. `git-signer --verify` WITH `PQVCS_REVOCATION_AUTHORITIES` env var also accepts it.
    let mut git_pinned_env = tool
        .command([
            "git-signer",
            "--pin",
            &victim_id,
            "--revocation-file",
            forged_manifest.to_str().unwrap(),
            "--status-fd=1",
            "--verify",
            sig_file.to_str().unwrap(),
            "-",
        ])
        .env("PQVCS_REVOCATION_AUTHORITIES", &attacker_id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    git_pinned_env
        .stdin
        .as_mut()
        .unwrap()
        .write_all(commit_payload)
        .unwrap();
    let git_pinned_env_out = git_pinned_env.wait_with_output().unwrap();
    assert_eq!(git_pinned_env_out.status.code(), Some(1));
    let git_pinned_env_stderr = String::from_utf8_lossy(&git_pinned_env_out.stderr);
    assert!(
        git_pinned_env_stderr.contains("key revoked"),
        "stderr={git_pinned_env_stderr}"
    );
}

#[test]
fn git_signer_unpinned_verify_uses_existing_laptop_key_and_is_read_only() {
    let payload =
        b"tree 0000000000000000000000000000000000000000\nauthor Dev <dev@example.com> 1750000000 +0000\n\nhello\n";

    // Create a laptop key in tool_signer's key store and sign a payload.
    let tool_signer = Tool::new("git-signer-unpinned-existing");
    let mut sign_child = tool_signer
        .command([
            "git-signer",
            "--status-fd=2",
            "-bsau",
            "Dev <dev@example.com>",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    sign_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload)
        .unwrap();
    let sign_out = sign_child.wait_with_output().unwrap();
    assert!(
        sign_out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let sig_file = tool_signer.dir().join("commit.asc");
    fs::write(&sig_file, &sign_out.stdout).unwrap();

    // 1. Unpinned --verify succeeds using the existing laptop key.
    let mut ok_child = tool_signer
        .command([
            "git-signer",
            "--status-fd=1",
            "--verify",
            sig_file.to_str().unwrap(),
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    ok_child.stdin.as_mut().unwrap().write_all(payload).unwrap();
    let ok_out = ok_child.wait_with_output().unwrap();
    assert!(
        ok_out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_status = String::from_utf8_lossy(&ok_out.stdout);
    assert!(ok_status.contains("[GNUPG:] GOODSIG"), "stdout={ok_status}");
    assert!(
        ok_status.contains("[GNUPG:] VALIDSIG"),
        "stdout={ok_status}"
    );

    // 2. Unpinned --verify with a mismatched --profile fails with BADSIG no-allowed-keys.
    let mut mismatch_child = tool_signer
        .command([
            "git-signer",
            "--profile",
            "strict",
            "--status-fd=1",
            "--verify",
            sig_file.to_str().unwrap(),
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    mismatch_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload)
        .unwrap();
    let mismatch_out = mismatch_child.wait_with_output().unwrap();
    assert_eq!(mismatch_out.status.code(), Some(1));
    let mismatch_status = String::from_utf8_lossy(&mismatch_out.stdout);
    assert!(
        mismatch_status.contains("[GNUPG:] BADSIG 0000000000000000 no-allowed-keys"),
        "stdout={mismatch_status}"
    );

    // 3. Unpinned --verify with no existing laptop key fails with BADSIG no-allowed-keys
    //    and never creates the keystore directory or key file.
    let tool_empty = Tool::new("git-signer-unpinned-missing");
    let key_dir = tool_empty.dir().join("empty-keys");
    assert!(!key_dir.exists());
    let mut missing_child = tool_empty
        .command([
            "git-signer",
            "--status-fd=1",
            "--verify",
            sig_file.to_str().unwrap(),
            "-",
        ])
        .env("PQVCS_SIGN_KEY_DIR", &key_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    missing_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload)
        .unwrap();
    let missing_out = missing_child.wait_with_output().unwrap();
    assert_eq!(missing_out.status.code(), Some(1));
    let missing_status = String::from_utf8_lossy(&missing_out.stdout);
    assert!(
        missing_status.contains("[GNUPG:] BADSIG 0000000000000000 no-allowed-keys"),
        "stdout={missing_status}"
    );
    assert!(
        !key_dir.exists(),
        "unpinned git-signer --verify must not create keystore directory"
    );
}
