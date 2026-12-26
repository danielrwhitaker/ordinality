//! End-to-end integration tests for HTTPS OIDC discovery & JWKS caching
//! (with offline fallback and `kid` rotation), transparency log submission &
//! offline Merkle inclusion proof verification, and RFC 3161 TSA verification.

use std::fs;
#[cfg(feature = "https-transport")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "https-transport")]
use std::sync::Arc;

use pqvcs_kernel_primitives::artifact::SignatureFile;
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::hash::HashAlgorithm;
use pqvcs_kernel_primitives::merkle::leaf_hash;
use pqvcs_sign::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};

#[cfg(feature = "https-transport")]
use crate::backend_https_helpers::{b64_std_decode, extract_json_str, node_hash, LocalHttpsServer};
use crate::backend_https_helpers::{
    build_rfc3161_timestamp_resp, cert_to_pem, format_generalized_time, jwk_for_p256, now_secs,
    self_signed_params, sign_es256_jwt, write_private_key, AwsLcP256Key,
};
use crate::common::Tool;

#[cfg(feature = "https-transport")]
#[test]
fn oidc_online_https_discovery_caches_jwks_rotates_kid_and_enforces_offline() {
    let tool = Tool::new("oidc-https-discovery");
    let oidc_key_1 = AwsLcP256Key::generate();
    let oidc_key_2 = AwsLcP256Key::generate();

    let jwk1 = jwk_for_p256(&oidc_key_1, "kid-1");
    let jwk2 = jwk_for_p256(&oidc_key_2, "kid-2");
    let phase = Arc::new(AtomicUsize::new(1));
    let jwks_hits = Arc::new(AtomicUsize::new(0));

    let phase_srv = Arc::clone(&phase);
    let hits_srv = Arc::clone(&jwks_hits);
    let port_holder = Arc::new(AtomicUsize::new(0));
    let port_srv = Arc::clone(&port_holder);

    let srv = LocalHttpsServer::start(Box::new(move |_method, path, _body| {
        let p = port_srv.load(Ordering::Relaxed);
        let issuer = format!("https://127.0.0.1:{p}");
        if path == "/.well-known/openid-configuration" {
            (
                200,
                format!(r#"{{"issuer":"{issuer}","jwks_uri":"{issuer}/jwks.json"}}"#),
            )
        } else if path == "/jwks.json" {
            hits_srv.fetch_add(1, Ordering::Relaxed);
            if phase_srv.load(Ordering::Relaxed) == 1 {
                (200, format!(r#"{{"keys":[{jwk1}]}}"#))
            } else {
                (200, format!(r#"{{"keys":[{jwk2}]}}"#))
            }
        } else {
            (404, r#"{"error":"not found"}"#.to_owned())
        }
    }));
    port_holder.store(srv.port as usize, Ordering::Relaxed);

    let issuer = srv.base_url();
    let ca_path = tool.dir().join("oidc-ca.pem");
    fs::write(&ca_path, &srv.ca_pem).unwrap();

    // Generate ephemeral key #1, sign artifact, and attest with kid-1 JWT.
    let eph1_path = tool.dir().join("eph1.key");
    let (eph1_pair, eph1_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    write_private_key(&eph1_path, eph1_secret.to_text().unwrap().as_str());
    let eph1_id = hex::encode(eph1_pair.key_id().as_bytes());

    let artifact1 = tool.dir().join("release1.bin");
    fs::write(&artifact1, b"oidc online discovery artifact 1").unwrap();
    assert!(tool
        .run([
            "sign",
            "--key-file",
            eph1_path.to_str().unwrap(),
            artifact1.to_str().unwrap(),
        ])
        .status
        .success());

    let now = now_secs();
    let jwt1 = sign_es256_jwt(
        &oidc_key_1,
        "kid-1",
        &issuer,
        "Ordinality-Labs/demo",
        &eph1_id,
        now.saturating_sub(60),
        now + 600,
    );
    let att1 = tool.dir().join("release1.bin.pqsig.oidc.json");
    let att1_out = tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph1_path.to_str().unwrap(),
            "--out",
            att1.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt1)
        .output()
        .unwrap();
    assert!(
        att1_out.status.success(),
        "{}",
        String::from_utf8_lossy(&att1_out.stderr)
    );

    // 1. Strict `--offline` BEFORE cache is populated must fail cleanly.
    let offline_miss = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-issuer",
        &issuer,
        "--oidc-repo",
        "Ordinality-Labs/demo",
        artifact1.to_str().unwrap(),
    ]);
    assert_eq!(offline_miss.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&offline_miss.stderr)
            .contains("\"kind\":\"oidc_verification_failed\""),
        "{}",
        String::from_utf8_lossy(&offline_miss.stderr)
    );

    // 2. Online discovery fetches JWKS, verifies artifact1, and populates cache.
    let online_ok = tool.run([
        "verify",
        "--oidc-issuer",
        &issuer,
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--ca-bundle",
        ca_path.to_str().unwrap(),
        artifact1.to_str().unwrap(),
    ]);
    assert!(
        online_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&online_ok.stderr)
    );
    assert_eq!(jwks_hits.load(Ordering::Relaxed), 1);

    // 3. Now `--offline` succeeds using the cached JWKS without contacting the server!
    let offline_hit = tool.run([
        "verify",
        "--offline",
        "--oidc-issuer",
        &issuer,
        "--oidc-repo",
        "Ordinality-Labs/demo",
        artifact1.to_str().unwrap(),
    ]);
    assert!(
        offline_hit.status.success(),
        "{}",
        String::from_utf8_lossy(&offline_hit.stderr)
    );
    assert_eq!(jwks_hits.load(Ordering::Relaxed), 1);

    // 4. Rotate server to kid-2 and verify artifact2 signed with kid-2 -> triggers auto-refresh!
    phase.store(2, Ordering::Relaxed);
    let eph2_path = tool.dir().join("eph2.key");
    let (eph2_pair, eph2_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    write_private_key(&eph2_path, eph2_secret.to_text().unwrap().as_str());
    let eph2_id = hex::encode(eph2_pair.key_id().as_bytes());

    let artifact2 = tool.dir().join("release2.bin");
    fs::write(&artifact2, b"oidc rotated kid artifact 2").unwrap();
    assert!(tool
        .run([
            "sign",
            "--key-file",
            eph2_path.to_str().unwrap(),
            artifact2.to_str().unwrap(),
        ])
        .status
        .success());
    let jwt2 = sign_es256_jwt(
        &oidc_key_2,
        "kid-2",
        &issuer,
        "Ordinality-Labs/demo",
        &eph2_id,
        now.saturating_sub(60),
        now + 600,
    );
    let att2 = tool.dir().join("release2.bin.pqsig.oidc.json");
    assert!(tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph2_path.to_str().unwrap(),
            "--out",
            att2.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt2)
        .output()
        .unwrap()
        .status
        .success());

    let rotated_ok = tool.run([
        "verify",
        "--oidc-issuer",
        &issuer,
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--ca-bundle",
        ca_path.to_str().unwrap(),
        artifact2.to_str().unwrap(),
    ]);
    assert!(
        rotated_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&rotated_ok.stderr)
    );
    assert_eq!(jwks_hits.load(Ordering::Relaxed), 2);

    // 5. Unpinned / mismatched issuer is strictly refused.
    let bad_issuer = tool.run([
        "--json",
        "verify",
        "--oidc-issuer",
        "http://127.0.0.1:1",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        artifact2.to_str().unwrap(),
    ]);
    assert_eq!(bad_issuer.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_issuer.stderr).contains("non-HTTPS"));

    srv.shutdown();
}

// ---------------------------------------------------------------------------
// 3. Transparency Log Submission, Offline Merkle Verification, & OIDC Window
// ---------------------------------------------------------------------------

#[cfg(feature = "https-transport")]
#[test]
fn tlog_submission_and_offline_merkle_inclusion_verification() {
    let tool = Tool::new("tlog-merkle");
    let log_pair = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let log_key_id = hex::encode(log_pair.key_id().as_bytes());
    let root_holder = Arc::new(std::sync::Mutex::new(String::new()));

    let log_pair_srv = Arc::clone(&log_pair);
    let root_srv = Arc::clone(&root_holder);
    let srv = LocalHttpsServer::start(Box::new(move |method, path, body| {
        if method == "POST" && path == "/v1/entries" {
            let body_str = std::str::from_utf8(body).unwrap();
            let statement_id = extract_json_str(body_str, "statement_id");
            let statement_b64 = extract_json_str(body_str, "statement_b64");
            let statement_bytes = b64_std_decode(&statement_b64);

            let integrated_time_ms = now_secs() * 1000;
            let leaf0 = leaf_hash(HashAlgorithm::Sha384, b"earlier-log-entry");
            let leaf1_payload = tlog_leaf_payload(&statement_bytes, integrated_time_ms);
            let leaf1 = leaf_hash(HashAlgorithm::Sha384, &leaf1_payload);
            let root = node_hash(HashAlgorithm::Sha384, &leaf0, &leaf1);
            let root_hex = hex::encode(&root);
            *root_srv.lock().unwrap() = root_hex;

            let origin = "ordinality.example/tlog/v1";
            let tree_size = 2u64;
            let checkpoint_time_ms = integrated_time_ms + 50;
            let cp_payload = tlog_checkpoint_payload(
                origin,
                tree_size,
                HashAlgorithm::Sha384,
                &root,
                checkpoint_time_ms,
            );
            let cp_sig = log_pair_srv.sign(&cp_payload).unwrap();
            let proof_json = render_tlog_proof_json(
                &statement_id,
                1,
                integrated_time_ms,
                &[leaf0.to_vec()],
                origin,
                tree_size,
                HashAlgorithm::Sha384,
                &root,
                checkpoint_time_ms,
                log_pair_srv.public(),
                &cp_sig,
            );
            (200, proof_json)
        } else {
            (404, r#"{"error":"not found"}"#.to_owned())
        }
    }));

    let ca_path = tool.dir().join("tlog-ca.pem");
    fs::write(&ca_path, &srv.ca_pem).unwrap();

    let key_path = tool.dir().join("signer.key");
    let (signer_pair, signer_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    write_private_key(&key_path, signer_secret.to_text().unwrap().as_str());
    let signer_key_id = hex::encode(signer_pair.key_id().as_bytes());

    let artifact = tool.dir().join("logged-release.tar.gz");
    fs::write(&artifact, b"artifact recorded in transparency log").unwrap();

    let tlog_url = srv.base_url();
    let sign_out = tool.run([
        "sign",
        "--key-file",
        key_path.to_str().unwrap(),
        "--tlog-url",
        &tlog_url,
        "--ca-bundle",
        ca_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        sign_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let proof_path = tool.dir().join("logged-release.tar.gz.pqsig.tlog.json");
    assert!(proof_path.is_file(), "expected sidecar .tlog.json proof");

    let expected_root = root_holder.lock().unwrap().clone();
    srv.shutdown();

    // 1. Offline verification with pinned --tlog-key and --tlog-root passes.
    let verify_ok = tool.run([
        "--json",
        "verify",
        "--offline",
        "--key",
        &signer_key_id,
        "--tlog-key",
        &log_key_id,
        "--tlog-root",
        &expected_root,
        artifact.to_str().unwrap(),
    ]);
    assert!(
        verify_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_json = String::from_utf8_lossy(&verify_ok.stdout);
    assert!(verify_json.contains("\"tlog\":{"), "{verify_json}");
    assert!(verify_json.contains(&expected_root), "{verify_json}");

    // 2. Wrong --tlog-root is rejected with tlog_verification_failed.
    let bad_root = tool.run([
        "--json",
        "verify",
        "--offline",
        "--key",
        &signer_key_id,
        "--tlog-key",
        &log_key_id,
        "--tlog-root",
        &"00".repeat(48),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(bad_root.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_root.stderr).contains("\"kind\":\"tlog_verification_failed\"")
    );

    // 3. Tampered inclusion proof sibling hash is rejected offline.
    let raw_proof = fs::read_to_string(&proof_path).unwrap();
    let tampered_proof = tool.dir().join("tampered.tlog.json");
    let leaf0_hex = hex::encode(leaf_hash(HashAlgorithm::Sha384, b"earlier-log-entry"));
    let bad_leaf_hex = hex::encode(leaf_hash(HashAlgorithm::Sha384, b"tampered-sibling"));
    fs::write(
        &tampered_proof,
        raw_proof.replace(&leaf0_hex, &bad_leaf_hex),
    )
    .unwrap();

    let bad_inclusion = tool.run([
        "--json",
        "verify",
        "--offline",
        "--key",
        &signer_key_id,
        "--tlog-key",
        &log_key_id,
        "--tlog-proof",
        tampered_proof.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(bad_inclusion.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_inclusion.stderr)
        .contains("\"kind\":\"tlog_verification_failed\""));
}

#[test]
fn tlog_offline_verification_requires_pinned_trust_anchor() {
    let tool = Tool::new("tlog-unpinned-anchor");

    let key_path = tool.dir().join("signer.key");
    let (signer_pair, signer_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    write_private_key(&key_path, signer_secret.to_text().unwrap().as_str());
    let signer_key_id = hex::encode(signer_pair.key_id().as_bytes());

    let artifact1 = tool.dir().join("release.bin");
    fs::write(&artifact1, b"release payload for unpinned tlog test").unwrap();
    let artifact2 = tool.dir().join("release2.bin");
    fs::write(&artifact2, b"second release payload for batch tlog test").unwrap();

    for artifact in [&artifact1, &artifact2] {
        let sign_out = tool.run([
            "sign",
            "--key-file",
            key_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ]);
        assert!(
            sign_out.status.success(),
            "{}",
            String::from_utf8_lossy(&sign_out.stderr)
        );
    }

    // Forge a 1-leaf self-signed .pqsig.tlog.json with a throwaway key for each artifact.
    let rogue_log_pair = KeyPair::generate(Profile::Default).unwrap();
    let forged_origin = "untrusted.example/self-signed-tlog";
    let forged_time_ms = 1_700_000_000_000u64;

    let write_forged_proof = |sig_path: &std::path::Path, proof_path: &std::path::Path| -> String {
        let sig_bytes = fs::read(sig_path).unwrap();
        let sig_file = SignatureFile::decode(&sig_bytes).unwrap();
        let stmt_id = sig_file.statement_id().unwrap().to_string();
        let leaf_payload = tlog_leaf_payload(&sig_file.signed.payload, forged_time_ms);
        let root = leaf_hash(HashAlgorithm::Sha384, &leaf_payload);
        let cp_payload = tlog_checkpoint_payload(
            forged_origin,
            1,
            HashAlgorithm::Sha384,
            &root,
            forged_time_ms + 10,
        );
        let cp_sig = rogue_log_pair.sign(&cp_payload).unwrap();
        let json = render_tlog_proof_json(
            &stmt_id,
            0,
            forged_time_ms,
            &[],
            forged_origin,
            1,
            HashAlgorithm::Sha384,
            &root,
            forged_time_ms + 10,
            rogue_log_pair.public(),
            &cp_sig,
        );
        fs::write(proof_path, json).unwrap();
        hex::encode(root)
    };

    let sidecar1 = tool.dir().join("release.bin.pqsig.tlog.json");
    let explicit_proof = tool.dir().join("explicit.tlog.json");
    let root1_hex = write_forged_proof(&tool.dir().join("release.bin.pqsig"), &sidecar1);
    fs::copy(&sidecar1, &explicit_proof).unwrap();
    let sidecar2 = tool.dir().join("release2.bin.pqsig.tlog.json");
    write_forged_proof(&tool.dir().join("release2.bin.pqsig"), &sidecar2);

    // 1. Auto-discovered sidecar without --tlog-key / --tlog-root must NOT report verified "tlog".
    let unpinned_sidecar = tool.run([
        "--json",
        "verify",
        "--offline",
        "--key",
        &signer_key_id,
        artifact1.to_str().unwrap(),
    ]);
    assert!(
        unpinned_sidecar.status.success(),
        "{}",
        String::from_utf8_lossy(&unpinned_sidecar.stderr)
    );
    let sidecar_json = String::from_utf8_lossy(&unpinned_sidecar.stdout);
    assert!(
        !sidecar_json.contains("\"tlog\""),
        "unpinned sidecar should not be reported as verified tlog: {sidecar_json}"
    );
    assert!(
        !sidecar_json.contains(forged_origin),
        "forged origin should not appear in output: {sidecar_json}"
    );

    // 2. Batch verification with unpinned sidecars must also omit "tlog".
    let batch_unpinned = tool.run([
        "--json",
        "verify",
        "--offline",
        "--key",
        &signer_key_id,
        artifact1.to_str().unwrap(),
        artifact2.to_str().unwrap(),
    ]);
    assert!(
        batch_unpinned.status.success(),
        "{}",
        String::from_utf8_lossy(&batch_unpinned.stderr)
    );
    let batch_json = String::from_utf8_lossy(&batch_unpinned.stdout);
    assert!(
        !batch_json.contains("\"tlog\""),
        "batch verify with unpinned sidecars should not report tlog: {batch_json}"
    );

    // 3. Explicit --tlog-proof without --tlog-key / --tlog-root must exit with tlog_verification_failed.
    let explicit_unpinned = tool.run([
        "--json",
        "verify",
        "--offline",
        "--key",
        &signer_key_id,
        "--tlog-proof",
        explicit_proof.to_str().unwrap(),
        artifact1.to_str().unwrap(),
    ]);
    assert_eq!(explicit_unpinned.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&explicit_unpinned.stderr)
            .contains("\"kind\":\"tlog_verification_failed\""),
        "{}",
        String::from_utf8_lossy(&explicit_unpinned.stderr)
    );

    // 4. Empty or whitespace-only --tlog-root must not count as a valid trust anchor.
    for empty_root in ["", "   "] {
        let with_proof = tool.run([
            "--json",
            "verify",
            "--offline",
            "--key",
            &signer_key_id,
            "--tlog-proof",
            explicit_proof.to_str().unwrap(),
            "--tlog-root",
            empty_root,
            artifact1.to_str().unwrap(),
        ]);
        assert_eq!(with_proof.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&with_proof.stderr)
                .contains("\"kind\":\"tlog_verification_failed\""),
            "{}",
            String::from_utf8_lossy(&with_proof.stderr)
        );

        let without_proof = tool.run([
            "--json",
            "verify",
            "--offline",
            "--key",
            &signer_key_id,
            "--tlog-root",
            empty_root,
            artifact1.to_str().unwrap(),
        ]);
        assert_eq!(without_proof.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&without_proof.stderr)
                .contains("\"kind\":\"tlog_verification_failed\""),
            "{}",
            String::from_utf8_lossy(&without_proof.stderr)
        );
    }

    // 5. Pinning --tlog-root alone (without --tlog-key) verifies the proof and reports "tlog".
    let pinned_root_ok = tool.run([
        "--json",
        "verify",
        "--offline",
        "--key",
        &signer_key_id,
        "--tlog-root",
        &root1_hex,
        artifact1.to_str().unwrap(),
    ]);
    assert!(
        pinned_root_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&pinned_root_ok.stderr)
    );
    let pinned_root_json = String::from_utf8_lossy(&pinned_root_ok.stdout);
    assert!(
        pinned_root_json.contains("\"tlog\":{"),
        "{pinned_root_json}"
    );
    assert!(pinned_root_json.contains(&root1_hex), "{pinned_root_json}");
}

#[test]
fn tlog_witnessed_time_validates_expired_oidc_jwt_and_rejects_out_of_window() {
    let tool = Tool::new("tlog-oidc-window");
    let oidc_key = AwsLcP256Key::generate();
    let jwks_path = tool.dir().join("jwks.json");
    fs::write(
        &jwks_path,
        format!(r#"{{"keys":[{}]}}"#, jwk_for_p256(&oidc_key, "k-exp")),
    )
    .unwrap();

    let (eph_pair, eph_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let eph_path = tool.dir().join("eph.key");
    write_private_key(&eph_path, eph_secret.to_text().unwrap().as_str());
    let eph_id = hex::encode(eph_pair.key_id().as_bytes());

    let artifact = tool.dir().join("old-release.bin");
    fs::write(&artifact, b"artifact signed during historical OIDC window").unwrap();
    assert!(tool
        .run([
            "sign",
            "--key-file",
            eph_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ])
        .status
        .success());

    let sig_bytes = fs::read(tool.dir().join("old-release.bin.pqsig")).unwrap();
    let sig_file = SignatureFile::decode(&sig_bytes).unwrap();
    let stmt_id = sig_file.statement_id().unwrap().to_string();
    let signing_secs = sig_file.statement().unwrap().record.claims.signing_time / 1000;

    // OIDC token window covers signing_secs (even though it could be historical).
    let issuer = "https://token.actions.githubusercontent.com";
    let jwt = sign_es256_jwt(
        &oidc_key,
        "k-exp",
        issuer,
        "Ordinality-Labs/demo",
        &eph_id,
        signing_secs.saturating_sub(120),
        signing_secs + 120,
    );
    let att_path = tool.dir().join("old-release.bin.pqsig.oidc.json");
    assert!(tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--out",
            att_path.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap()
        .status
        .success());

    let log_pair = KeyPair::generate(Profile::Default).unwrap();
    let log_key_id = hex::encode(log_pair.key_id().as_bytes());

    // Build a tlog proof whose integrated_time_ms is INSIDE the JWT window.
    let write_proof = |path: &std::path::Path, integrated_time_ms: u64| {
        let leaf_payload = tlog_leaf_payload(&sig_file.signed.payload, integrated_time_ms);
        let root = leaf_hash(HashAlgorithm::Sha384, &leaf_payload);
        let cp_payload = tlog_checkpoint_payload(
            "ordinality.example/tlog/v1",
            1,
            HashAlgorithm::Sha384,
            &root,
            integrated_time_ms + 10,
        );
        let cp_sig = log_pair.sign(&cp_payload).unwrap();
        let json = render_tlog_proof_json(
            &stmt_id,
            0,
            integrated_time_ms,
            &[],
            "ordinality.example/tlog/v1",
            1,
            HashAlgorithm::Sha384,
            &root,
            integrated_time_ms + 10,
            log_pair.public(),
            &cp_sig,
        );
        fs::write(path, json).unwrap();
    };

    let good_proof = tool.dir().join("good.tlog.json");
    write_proof(&good_proof, signing_secs * 1000);
    let ok = tool.run([
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--tlog-key",
        &log_key_id,
        "--tlog-proof",
        good_proof.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Build a tlog proof whose integrated_time_ms is AFTER the JWT expiration + skew.
    let late_proof = tool.dir().join("late.tlog.json");
    write_proof(&late_proof, (signing_secs + 1000) * 1000);
    let rejected = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--tlog-key",
        &log_key_id,
        "--tlog-proof",
        late_proof.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(rejected.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("transparency log integrated_time"),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );
}

// ---------------------------------------------------------------------------
// 4. RFC 3161 CMS SignedData + TSTInfo Cryptographic TSA Verification
// ---------------------------------------------------------------------------

#[test]
fn rfc3161_timestamp_token_verified_against_trusted_tsa_cert_and_rejects_tampering() {
    let tool = Tool::new("rfc3161-tsa");
    let oidc_key = AwsLcP256Key::generate();
    let jwks_path = tool.dir().join("jwks.json");
    fs::write(
        &jwks_path,
        format!(r#"{{"keys":[{}]}}"#, jwk_for_p256(&oidc_key, "k-tsa")),
    )
    .unwrap();

    // Generate trusted TSA keypair & X.509 certificate, plus an untrusted one.
    let tsa_key = AwsLcP256Key::generate();
    let tsa_cert = self_signed_params(vec!["tsa.ordinality.example".to_owned()], 2)
        .self_signed(&tsa_key)
        .unwrap();
    let tsa_cert_path = tool.dir().join("tsa.pem");
    fs::write(&tsa_cert_path, cert_to_pem(tsa_cert.der().as_ref())).unwrap();

    let untrusted_key = AwsLcP256Key::generate();
    let untrusted_cert = self_signed_params(vec!["rogue.example".to_owned()], 3)
        .self_signed(&untrusted_key)
        .unwrap();
    let untrusted_cert_path = tool.dir().join("untrusted-tsa.pem");
    fs::write(
        &untrusted_cert_path,
        cert_to_pem(untrusted_cert.der().as_ref()),
    )
    .unwrap();

    let (eph_pair, eph_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let eph_path = tool.dir().join("eph.key");
    write_private_key(&eph_path, eph_secret.to_text().unwrap().as_str());
    let eph_id = hex::encode(eph_pair.key_id().as_bytes());

    let artifact = tool.dir().join("tsa-release.bin");
    fs::write(&artifact, b"rfc3161 timestamped artifact").unwrap();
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
    let jwt = sign_es256_jwt(
        &oidc_key,
        "k-tsa",
        "https://token.actions.githubusercontent.com",
        "Ordinality-Labs/demo",
        &eph_id,
        now.saturating_sub(60),
        now + 600,
    );
    let gen_time = format_generalized_time(now);

    // 1. Valid RFC 3161 TimeStampResp passes with --tsa-cert.
    let good_tsr = build_rfc3161_timestamp_resp(&tsa_key, jwt.as_bytes(), &gen_time, false);
    let good_tsr_path = tool.dir().join("good.tsr");
    fs::write(&good_tsr_path, &good_tsr).unwrap();

    let att_path = tool.dir().join("tsa-release.bin.pqsig.oidc.json");
    let att_out = tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--timestamp-token",
            good_tsr_path.to_str().unwrap(),
            "--out",
            att_path.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap();
    assert!(
        att_out.status.success(),
        "{}",
        String::from_utf8_lossy(&att_out.stderr)
    );

    let verify_ok = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--tsa-cert",
        tsa_cert_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        verify_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_json = String::from_utf8_lossy(&verify_ok.stdout);
    assert!(
        verify_json.contains(&format!("\"verified_timestamp_secs\":{now}")),
        "{verify_json}"
    );

    // 2. Untrusted TSA cert is rejected.
    let bad_cert = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--tsa-cert",
        untrusted_cert_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(bad_cert.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_cert.stderr).contains("\"kind\":\"oidc_verification_failed\"")
    );

    // 3. Wrong messageImprint is rejected.
    let wrong_imprint_tsr =
        build_rfc3161_timestamp_resp(&tsa_key, b"different-oidc-token", &gen_time, false);
    let wrong_imprint_path = tool.dir().join("wrong-imprint.tsr");
    fs::write(&wrong_imprint_path, &wrong_imprint_tsr).unwrap();
    let att_wrong = tool.dir().join("wrong-imprint.oidc.json");
    assert!(tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--timestamp-token",
            wrong_imprint_path.to_str().unwrap(),
            "--out",
            att_wrong.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap()
        .status
        .success());
    let bad_imprint = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--oidc-attestation",
        att_wrong.to_str().unwrap(),
        "--tsa-cert",
        tsa_cert_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(bad_imprint.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_imprint.stderr).contains("messageImprint"),
        "{}",
        String::from_utf8_lossy(&bad_imprint.stderr)
    );

    // 4. Tampered CMS signature is rejected.
    let bad_sig_tsr = build_rfc3161_timestamp_resp(&tsa_key, jwt.as_bytes(), &gen_time, true);
    let bad_sig_path = tool.dir().join("bad-sig.tsr");
    fs::write(&bad_sig_path, &bad_sig_tsr).unwrap();
    let att_bad_sig = tool.dir().join("bad-sig.oidc.json");
    assert!(tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--timestamp-token",
            bad_sig_path.to_str().unwrap(),
            "--out",
            att_bad_sig.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap()
        .status
        .success());
    let bad_sig_res = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--oidc-attestation",
        att_bad_sig.to_str().unwrap(),
        "--tsa-cert",
        tsa_cert_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(bad_sig_res.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_sig_res.stderr)
        .contains("\"kind\":\"oidc_verification_failed\""));
}
