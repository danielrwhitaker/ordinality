//! Regression tests for the cross-process `SignedM6Proof` disk cache.

use std::fs;

use crate::m6_export::hex_bytes;
use pqvcs_server_sim_test_support::m6_signed_proof::{
    build_signed_agent_proof_for_scope, scope_from_proof, POSITIVE_PROOF,
};
use pqvcs_server_sim_test_support::m6_signed_proof_cache::{
    load_or_build_signed_proof_in, signed_proof_cache_key, signed_proof_cache_path,
};

#[test]
fn signed_proof_disk_cache_round_trips_recovers_from_corruption_and_invalidates_on_key_change() {
    let dir = crate::m6_export::TestDir::new("signed-proof-disk-cache");
    let scope = scope_from_proof([0x41; 16], POSITIVE_PROOF);
    let other_scope = scope_from_proof([0x42; 16], POSITIVE_PROOF);
    let key_a = signed_proof_cache_key(&scope, 100, 200);
    let key_b = signed_proof_cache_key(&scope, 100, 201);
    let key_other_scope = signed_proof_cache_key(&other_scope, 100, 200);
    assert_ne!(key_a, key_b);
    assert_ne!(key_a, key_other_scope);

    let mut builds = 0usize;
    let first = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        build_signed_agent_proof_for_scope(&scope, 100, 200)
    });
    assert_eq!(builds, 1);

    let second = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        panic!("warm SignedM6Proof disk cache must not re-run ML-DSA-87 builder");
    });
    assert_eq!(builds, 1);
    assert_eq!(second.proof_bytes, first.proof_bytes);
    assert_eq!(second.closure_objects, first.closure_objects);
    assert_eq!(second.scope, first.scope);
    assert_eq!(second.not_before, first.not_before);
    assert_eq!(second.expiry, first.expiry);

    // Corrupt JSON triggers rebuild and atomic overwrite.
    let path_a = signed_proof_cache_path(dir.path(), &key_a);
    fs::write(&path_a, b"{corrupt-signed-proof-cache").unwrap();
    let recovered = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        build_signed_agent_proof_for_scope(&scope, 100, 200)
    });
    assert_eq!(builds, 2);

    // Tampered closure object bytes fail SHA-384 integrity check and trigger rebuild.
    let mut tampered: serde_json::Value =
        serde_json::from_slice(&fs::read(&path_a).unwrap()).unwrap();
    tampered["closure_objects"][0]["bytes"] = serde_json::json!(hex_bytes(b"tampered-bytes"));
    fs::write(&path_a, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let after_tamper = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        build_signed_agent_proof_for_scope(&scope, 100, 200)
    });
    assert_eq!(builds, 3);
    assert_eq!(after_tamper.closure_objects, recovered.closure_objects);

    // Repaired cache entry is reused on next read.
    let reused = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        panic!("repaired SignedM6Proof cache entry must be reused");
    });
    assert_eq!(reused.proof_bytes, after_tamper.proof_bytes);

    // Distinct cache key misses and writes a separate file.
    let _other = load_or_build_signed_proof_in(dir.path(), &key_b, &scope, 100, 201, || {
        builds += 1;
        build_signed_agent_proof_for_scope(&scope, 100, 201)
    });
    assert_eq!(builds, 4);
    assert!(signed_proof_cache_path(dir.path(), &key_b).is_file());
}
