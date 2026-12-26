//! End-to-end integration tests for pluggable OS keychain, PKCS#11, and HTTPS
//! cloud KMS signer backends.

use std::fs;
#[cfg(feature = "https-transport")]
use std::sync::Arc;

use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};

use crate::backend_https_helpers::write_private_key;
#[cfg(feature = "https-transport")]
use crate::backend_https_helpers::{b64_std_decode, extract_json_str, LocalHttpsServer};
use crate::common::Tool;

#[test]
fn os_keychain_and_pkcs11_signers_key_sign_and_verify() {
    let tool = Tool::new("pluggable-keychain-pkcs11");
    let keychain_dir = tool.dir().join("keychain-store");
    let pkcs11_dir = tool.dir().join("pkcs11-tokens");
    fs::create_dir_all(&keychain_dir).unwrap();
    fs::create_dir_all(&pkcs11_dir).unwrap();

    // Provision a real key inside the keychain store directory (`<dir>/<service>/<account>`).
    let (kc_pair, kc_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    write_private_key(
        &keychain_dir.join("pqvcs-sign").join("prod"),
        kc_secret.to_text().unwrap().as_str(),
    );
    let kc_key_id = hex::encode(kc_pair.key_id().as_bytes());

    let artifact_kc = tool.dir().join("kc-release.bin");
    fs::write(&artifact_kc, b"os-keychain signed artifact").unwrap();

    let key_out = tool
        .command([
            "--json",
            "key",
            "--signer-backend",
            "os-keychain",
            "--key-uri",
            "keychain://pqvcs-sign/prod",
        ])
        .env("PQVCS_KEYCHAIN_STORE_DIR", &keychain_dir)
        .output()
        .unwrap();
    assert!(
        key_out.status.success(),
        "{}",
        String::from_utf8_lossy(&key_out.stderr)
    );
    let key_json = String::from_utf8_lossy(&key_out.stdout);
    assert!(
        key_json.contains("\"backend\":\"os-keychain\""),
        "{key_json}"
    );
    assert!(key_json.contains(&kc_key_id), "{key_json}");

    let sign_out = tool
        .command([
            "--json",
            "sign",
            "--signer-backend",
            "os-keychain",
            "--key-uri",
            "keychain://pqvcs-sign/prod",
            artifact_kc.to_str().unwrap(),
        ])
        .env("PQVCS_KEYCHAIN_STORE_DIR", &keychain_dir)
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    assert!(String::from_utf8_lossy(&sign_out.stdout).contains("\"backend\":\"os-keychain\""));

    let verify_kc = tool.run(["verify", "--key", &kc_key_id, artifact_kc.to_str().unwrap()]);
    assert!(
        verify_kc.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_kc.stderr)
    );

    // Provision a real key inside the PKCS#11 token store directory (`<dir>/<token>/<object>`).
    let (hsm_pair, hsm_secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    write_private_key(
        &pkcs11_dir.join("yubihsm").join("hsm-key"),
        hsm_secret.to_text().unwrap().as_str(),
    );
    let hsm_key_id = hex::encode(hsm_pair.key_id().as_bytes());

    let artifact_hsm = tool.dir().join("hsm-release.bin");
    fs::write(&artifact_hsm, b"pkcs11 hsm signed artifact").unwrap();

    let sign_hsm = tool
        .command([
            "--json",
            "sign",
            "--signer-backend",
            "pkcs11",
            "--key-uri",
            "pkcs11:token=yubihsm;object=hsm-key",
            artifact_hsm.to_str().unwrap(),
        ])
        .env("PQVCS_PKCS11_TOKEN_DIR", &pkcs11_dir)
        .output()
        .unwrap();
    assert!(
        sign_hsm.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_hsm.stderr)
    );
    assert!(String::from_utf8_lossy(&sign_hsm.stdout).contains("\"backend\":\"pkcs11\""));

    let verify_hsm = tool.run([
        "verify",
        "--key",
        &hsm_key_id,
        "--profile",
        "strict",
        artifact_hsm.to_str().unwrap(),
    ]);
    assert!(
        verify_hsm.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_hsm.stderr)
    );
}

#[cfg(feature = "https-transport")]
#[test]
fn cloud_kms_https_signer_never_exposes_private_key_to_cli() {
    let tool = Tool::new("cloud-kms-https");
    let kms_pair = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let kms_key_id = hex::encode(kms_pair.key_id().as_bytes());
    let kms_alg = std::str::from_utf8(kms_pair.alg().id()).unwrap().to_owned();
    let kms_pub_hex = hex::encode(kms_pair.public().encode());

    let pair_for_srv = Arc::clone(&kms_pair);
    let srv = LocalHttpsServer::start(Box::new(move |method, path, body| {
        if method == "GET" && path.starts_with("/v1/keys/") && !path.ends_with("/sign") {
            (
                200,
                format!(r#"{{"algorithm":"{kms_alg}","public_key":"{kms_pub_hex}"}}"#),
            )
        } else if method == "POST" && path.starts_with("/v1/keys/") && path.ends_with("/sign") {
            let body_str = std::str::from_utf8(body).unwrap();
            let payload_b64 = extract_json_str(body_str, "message_b64");
            let payload = b64_std_decode(&payload_b64);
            let sig = pair_for_srv.sign(&payload).unwrap();
            (
                200,
                format!(r#"{{"signature":"{}"}}"#, hex::encode(sig.bytes())),
            )
        } else {
            (404, r#"{"error":"not found"}"#.to_owned())
        }
    }));

    let ca_path = tool.dir().join("kms-ca.pem");
    fs::write(&ca_path, &srv.ca_pem).unwrap();

    let kms_endpoint = srv.base_url();
    let key_uri = "kms://ordinality-test/keys/prod-release";
    let artifact = tool.dir().join("kms-artifact.tar.gz");
    fs::write(&artifact, b"cloud-kms-signed-release-bytes").unwrap();

    // `pqvcs-sign key` queries the KMS public key without any local private key.
    let key_out = tool
        .command([
            "--json",
            "key",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            key_uri,
            "--ca-bundle",
            ca_path.to_str().unwrap(),
        ])
        .env("PQVCS_KMS_ENDPOINT", &kms_endpoint)
        .output()
        .unwrap();
    assert!(
        key_out.status.success(),
        "{}",
        String::from_utf8_lossy(&key_out.stderr)
    );
    let key_json = String::from_utf8_lossy(&key_out.stdout);
    assert!(key_json.contains("\"backend\":\"cloud-kms\""), "{key_json}");
    assert!(key_json.contains(&kms_key_id), "{key_json}");

    // `pqvcs-sign sign` delegates signing over HTTPS to the KMS server.
    let sign_out = tool
        .command([
            "--json",
            "sign",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            key_uri,
            "--ca-bundle",
            ca_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ])
        .env("PQVCS_KMS_ENDPOINT", &kms_endpoint)
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    assert!(String::from_utf8_lossy(&sign_out.stdout).contains("\"backend\":\"cloud-kms\""));

    srv.shutdown();

    // Offline verification succeeds against the KMS public Key_ID.
    let verify_out = tool.run(["verify", "--key", &kms_key_id, artifact.to_str().unwrap()]);
    assert!(
        verify_out.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

#[cfg(not(feature = "https-transport"))]
#[test]
fn cloud_kms_https_signer_fails_closed_without_https_transport_feature() {
    let tool = Tool::new("cloud-kms-https-disabled");
    let key_out = tool
        .command([
            "--json",
            "key",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            "kms://ordinality-test/keys/prod-release",
        ])
        .env("PQVCS_KMS_ENDPOINT", "https://127.0.0.1:8443")
        .output()
        .unwrap();
    assert_eq!(key_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&key_out.stderr);
    assert!(
        stderr.contains("\"kind\":\"signer_backend_error\""),
        "{stderr}"
    );
    assert!(stderr.contains("--features https-transport"), "{stderr}");
}

// ---------------------------------------------------------------------------
// 2. Online HTTPS OIDC Discovery, JWKS Caching, kid Rotation, & Offline Mode
// ---------------------------------------------------------------------------
