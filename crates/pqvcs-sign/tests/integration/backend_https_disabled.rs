//! Integration tests verifying fail-closed behavior when `pqvcs-sign` is built
//! without the opt-in `https-transport` Cargo feature.

use std::fs;

use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};

use crate::backend_https_helpers::{now_secs, sign_es256_jwt, write_private_key, AwsLcP256Key};
use crate::common::Tool;

#[test]
fn oidc_online_discovery_fails_closed_without_https_transport_feature() {
    let tool = Tool::new("oidc-https-disabled");
    let oidc_key = AwsLcP256Key::generate();
    let (eph_pair, eph_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let eph_path = tool.dir().join("eph.key");
    write_private_key(&eph_path, eph_secret.to_text().unwrap().as_str());
    let eph_id = hex::encode(eph_pair.key_id().as_bytes());

    let artifact = tool.dir().join("release.bin");
    fs::write(&artifact, b"oidc online discovery disabled").unwrap();
    assert!(tool
        .run([
            "sign",
            "--key-file",
            eph_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ])
        .status
        .success());

    let now = now_secs();
    let issuer = "https://127.0.0.1:8443";
    let jwt = sign_es256_jwt(
        &oidc_key,
        "kid-disabled",
        issuer,
        "Ordinality-Labs/demo",
        &eph_id,
        now.saturating_sub(60),
        now + 600,
    );
    let att = tool.dir().join("release.bin.pqsig.oidc.json");
    assert!(tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--out",
            att.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap()
        .status
        .success());

    let out = tool.run([
        "--json",
        "verify",
        "--oidc-issuer",
        issuer,
        "--oidc-repo",
        "Ordinality-Labs/demo",
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("\"kind\":\"oidc_verification_failed\""),
        "{stderr}"
    );
    assert!(stderr.contains("--features https-transport"), "{stderr}");
    assert!(stderr.contains("--oidc-jwks"), "{stderr}");
    assert!(stderr.contains("--offline"), "{stderr}");
}

#[test]
fn tlog_submission_fails_closed_without_https_transport_feature() {
    let tool = Tool::new("tlog-https-disabled");
    let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let key_path = tool.dir().join("signer.key");
    write_private_key(&key_path, secret.to_text().unwrap().as_str());

    let artifact = tool.dir().join("logged-release.tar.gz");
    fs::write(&artifact, b"tlog submission disabled").unwrap();

    let out = tool.run([
        "--json",
        "sign",
        "--key-file",
        key_path.to_str().unwrap(),
        "--tlog-url",
        "https://127.0.0.1:8443",
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("\"kind\":\"tlog_verification_failed\""),
        "{stderr}"
    );
    assert!(stderr.contains("--features https-transport"), "{stderr}");
}
