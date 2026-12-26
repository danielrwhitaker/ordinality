use pqvcs_build_firewall::precomputed::remap_workspace_manifests;

use pqvcs_build_firewall::precomputed::{encode_hex, sha256_hex, sha256_pure, PrecomputedGraph};
use std::path::Path;
use std::path::PathBuf;

fn sample_bundle_json(lock_sha256: &str) -> String {
    format!(
        r#"{{
  "schema_version": "1",
  "cargo_lock_sha256": "{lock_sha256}",
  "workspace_root": "/build/repo",
  "metadata_json": "{{\"packages\":[],\"workspace_members\":[],\"resolve\":{{\"nodes\":[]}}}}",
  "tree_features": {{
    "workspace": {{
      "syn@3.0.10": ["clone-impls,default"],
      "pqvcs-wire": []
    }},
    "interim": {{
      "syn@3.0.10": ["clone-impls,default"],
      "pqvcs-wire": []
    }}
  }}
}}"#
    )
}

#[test]
fn sha256_pure_matches_nist_vectors_and_provider() {
    assert_eq!(
        encode_hex(&sha256_pure(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        encode_hex(&sha256_pure(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"ordinality-lock"),
        encode_hex(&sha256_pure(b"ordinality-lock"))
    );
}

#[test]
fn parse_and_verify_accepts_matching_digest_and_rejects_mismatch() {
    let lock_bytes = b"version = 4\n";
    let digest = sha256_hex(lock_bytes);
    let valid = sample_bundle_json(&digest);
    let parsed = PrecomputedGraph::parse_and_verify("bundle.json", &valid, &digest)
        .expect("matching digest must succeed");
    assert_eq!(parsed.cargo_lock_sha256(), digest);
    assert_eq!(
        parsed
            .tree_features("workspace", "syn@3.0.10")
            .expect("syn features"),
        vec!["clone-impls,default".to_owned()]
    );
    assert!(parsed
        .tree_features("workspace", "pqvcs-wire")
        .expect("wire features")
        .is_empty());
    assert!(parsed.tree_features("workspace", "missing-pkg").is_err());
    assert!(parsed.tree_features("unknown-scope", "pqvcs-wire").is_err());

    let wrong_digest = "0".repeat(64);
    let err = PrecomputedGraph::parse_and_verify("bundle.json", &valid, &wrong_digest)
        .expect_err("mismatched Cargo.lock digest must fail closed");
    assert!(
        err.to_string().contains("Cargo.lock SHA-256 mismatch"),
        "unexpected error: {err}"
    );
}

#[test]
fn parse_and_verify_rejects_malformed_and_wrong_schema_version() {
    let digest = sha256_hex(b"lock");
    assert!(PrecomputedGraph::parse_and_verify("b.json", "{bad", &digest).is_err());
    let bad_version =
        sample_bundle_json(&digest).replace(r#""schema_version": "1""#, r#""schema_version": "2""#);
    let err = PrecomputedGraph::parse_and_verify("b.json", &bad_version, &digest)
        .expect_err("wrong schema_version must fail closed");
    assert!(err.to_string().contains("unsupported schema_version"));
}

#[test]
fn remap_workspace_manifests_rewrites_member_paths() {
    let mut metadata = pqvcs_build_firewall::metadata::parse_metadata(
        r#"{
              "packages": [
                {
                  "id": "pkg-a",
                  "name": "pqvcs-kernel",
                  "version": "0.1.0",
                  "manifest_path": "/build/repo/crates/pqvcs-kernel/Cargo.toml",
                  "source": null,
                  "license": "MIT",
                  "dependencies": [],
                  "features": {}
                }
              ],
              "workspace_members": ["pkg-a"],
              "resolve": { "nodes": [{ "id": "pkg-a", "deps": [], "features": [] }] }
            }"#,
    )
    .expect("parse metadata");
    let local_root = PathBuf::from("/shard/checkout");
    remap_workspace_manifests(&mut metadata, "/build/repo", &local_root).expect("remap succeeds");
    let pkg = metadata.packages.get("pkg-a").expect("pkg-a");
    assert_eq!(
        Path::new(&pkg.manifest_path),
        local_root.join("crates/pqvcs-kernel/Cargo.toml")
    );
}
