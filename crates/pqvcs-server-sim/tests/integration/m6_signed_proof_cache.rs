//! Cross-process disk cache for `SignedM6Proof` fixtures.

use std::fs;
use std::path::{Path, PathBuf};

use crate::common::m6_signed_proof::{
    trust_anchors_from_signer_keys, SignedM6Proof, POSITIVE_PROOF,
};
use crate::common::test_keys::{TEST_ONLY_STRICT_M6_AGENT_KEY, TEST_ONLY_STRICT_M6_DEVICE_KEY};
use crate::m6_cache::{atomic_write_file, unhex_bytes, unhex_digest, SignerKeyPairs};
use crate::m6_export::hex_bytes;
use pqvcs_server_hosted::hosted_archive::{ArchiveObjectInput, ArchiveObjectKind};
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedScope};

const SIGNED_PROOF_CACHE_VERSION: u32 = 1;

fn signed_proof_cache_key_for(
    positive_proof: &[u8],
    device_key: &str,
    agent_key: &str,
    scope: &HostedScope,
    not_before: u64,
    expiry: u64,
) -> String {
    let encoded_scope = scope.encode_vec().expect("encode hosted scope");
    let mut payload = Vec::new();
    payload.extend_from_slice(&SIGNED_PROOF_CACHE_VERSION.to_be_bytes());
    for chunk in [
        positive_proof,
        device_key.as_bytes(),
        agent_key.as_bytes(),
        encoded_scope.as_slice(),
    ] {
        payload.extend_from_slice(&u64::try_from(chunk.len()).unwrap().to_be_bytes());
        payload.extend_from_slice(chunk);
    }
    payload.extend_from_slice(&not_before.to_be_bytes());
    payload.extend_from_slice(&expiry.to_be_bytes());
    hex_bytes(&sha384(&payload))
}

pub(crate) fn signed_proof_cache_key(scope: &HostedScope, not_before: u64, expiry: u64) -> String {
    signed_proof_cache_key_for(
        POSITIVE_PROOF,
        TEST_ONLY_STRICT_M6_DEVICE_KEY,
        TEST_ONLY_STRICT_M6_AGENT_KEY,
        scope,
        not_before,
        expiry,
    )
}

fn signed_proof_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "signed-proof-v{SIGNED_PROOF_CACHE_VERSION}-{cache_key}.json"
    ))
}

fn serialize_signed_proof_cache(
    cache_key: &str,
    signed: &SignedM6Proof,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let closure_objects = signed
        .closure_objects
        .iter()
        .map(|object| {
            serde_json::json!({
                "name": object.name,
                "kind": object.kind.code(),
                "class": object.class.code(),
                "object_id": hex_bytes(&object.object_id),
                "bytes": hex_bytes(&object.bytes),
                "in_declared_closure": object.in_declared_closure,
            })
        })
        .collect::<Vec<_>>();
    let keys = signer_keys
        .iter()
        .map(|(alg, encoded)| {
            serde_json::json!({
                "alg": hex_bytes(alg),
                "public_key": hex_bytes(encoded),
            })
        })
        .collect::<Vec<_>>();
    let encoded_scope = signed.scope.encode_vec().expect("encode hosted scope");
    serde_json::to_vec(&serde_json::json!({
        "version": SIGNED_PROOF_CACHE_VERSION,
        "cache_key": cache_key,
        "scope": hex_bytes(&encoded_scope),
        "proof_bytes": hex_bytes(&signed.proof_bytes),
        "closure_objects": closure_objects,
        "signer_keys": keys,
        "not_before": signed.not_before,
        "expiry": signed.expiry,
    }))
    .unwrap()
}

fn deserialize_signed_proof_cache(
    bytes: &[u8],
    expected_key: &str,
    scope: &HostedScope,
    expected_not_before: u64,
    expected_expiry: u64,
) -> Option<SignedM6Proof> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let version = value.get("version")?.as_u64()?;
    if version != u64::from(SIGNED_PROOF_CACHE_VERSION) {
        return None;
    }
    if value.get("cache_key")?.as_str()? != expected_key {
        return None;
    }
    let expected_scope = scope.encode_vec().ok()?;
    if unhex_bytes(value.get("scope")?.as_str()?)? != expected_scope {
        return None;
    }
    let not_before = value.get("not_before")?.as_u64()?;
    let expiry = value.get("expiry")?.as_u64()?;
    if not_before != expected_not_before || expiry != expected_expiry {
        return None;
    }
    let proof_bytes = unhex_bytes(value.get("proof_bytes")?.as_str()?)?;
    let raw_objects = value.get("closure_objects")?.as_array()?;
    let mut closure_objects = Vec::with_capacity(raw_objects.len());
    for entry in raw_objects {
        let name = entry.get("name")?.as_str()?.to_owned();
        let kind = ArchiveObjectKind::from_code(entry.get("kind")?.as_u64()?)?;
        let class = EvidenceClass::from_code(entry.get("class")?.as_u64()?, 0).ok()?;
        let object_id = unhex_digest(entry.get("object_id")?.as_str()?)?;
        let bytes = unhex_bytes(entry.get("bytes")?.as_str()?)?;
        if sha384(&bytes) != object_id {
            return None;
        }
        let in_declared_closure = entry.get("in_declared_closure")?.as_bool()?;
        closure_objects.push(ArchiveObjectInput {
            name,
            kind,
            class,
            object_id,
            bytes,
            in_declared_closure,
        });
    }
    let raw_keys = value.get("signer_keys")?.as_array()?;
    let mut signer_keys = Vec::with_capacity(raw_keys.len());
    for entry in raw_keys {
        let alg = unhex_bytes(entry.get("alg")?.as_str()?)?;
        let public_key = unhex_bytes(entry.get("public_key")?.as_str()?)?;
        signer_keys.push((alg, public_key));
    }
    let trust_anchors = trust_anchors_from_signer_keys(&signer_keys, false)?;
    Some(SignedM6Proof {
        proof_bytes,
        trust_anchors,
        scope: scope.clone(),
        closure_objects,
        not_before,
        expiry,
    })
}

pub(crate) fn load_or_build_signed_proof_in<F>(
    cache_dir: &Path,
    cache_key: &str,
    scope: &HostedScope,
    not_before: u64,
    expiry: u64,
    build: F,
) -> SignedM6Proof
where
    F: FnOnce() -> (SignedM6Proof, SignerKeyPairs),
{
    let cache_path = signed_proof_cache_path(cache_dir, cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) =
            deserialize_signed_proof_cache(&bytes, cache_key, scope, not_before, expiry)
    {
        return cached;
    }
    let (signed, signer_keys) = build();
    let encoded = serialize_signed_proof_cache(cache_key, &signed, &signer_keys);
    let _ = atomic_write_file(&cache_path, &encoded);
    signed
}

#[test]
fn signed_proof_disk_cache_round_trips_recovers_from_corruption_and_invalidates_on_key_change() {
    let dir = crate::m6_export::TestDir::new("signed-proof-disk-cache");
    let scope = crate::common::m6_signed_proof::scope_from_proof([0x41; 16], POSITIVE_PROOF);
    let other_scope = crate::common::m6_signed_proof::scope_from_proof([0x42; 16], POSITIVE_PROOF);
    let key_a = signed_proof_cache_key(&scope, 100, 200);
    let key_b = signed_proof_cache_key(&scope, 100, 201);
    let key_other_scope = signed_proof_cache_key(&other_scope, 100, 200);
    assert_ne!(key_a, key_b);
    assert_ne!(key_a, key_other_scope);

    let mut builds = 0usize;
    let first = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        crate::common::m6_signed_proof::build_signed_agent_proof_for_scope(&scope, 100, 200)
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
        crate::common::m6_signed_proof::build_signed_agent_proof_for_scope(&scope, 100, 200)
    });
    assert_eq!(builds, 2);

    // Tampered closure object bytes fail SHA-384 integrity check and trigger rebuild.
    let mut tampered: serde_json::Value =
        serde_json::from_slice(&fs::read(&path_a).unwrap()).unwrap();
    tampered["closure_objects"][0]["bytes"] = serde_json::json!(hex_bytes(b"tampered-bytes"));
    fs::write(&path_a, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let after_tamper = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        crate::common::m6_signed_proof::build_signed_agent_proof_for_scope(&scope, 100, 200)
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
        crate::common::m6_signed_proof::build_signed_agent_proof_for_scope(&scope, 100, 201)
    });
    assert_eq!(builds, 4);
    assert!(signed_proof_cache_path(dir.path(), &key_b).is_file());
}
