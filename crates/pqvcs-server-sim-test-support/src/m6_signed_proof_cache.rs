//! Cross-process disk cache for `SignedM6Proof` fixtures.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::encoding::hex;
use crate::m6_signed_proof::{trust_anchors_from_signer_keys, SignedM6Proof, POSITIVE_PROOF};
use crate::test_keys::{TEST_ONLY_STRICT_M6_AGENT_KEY, TEST_ONLY_STRICT_M6_DEVICE_KEY};
use pqvcs_server_hosted::hosted_archive::{ArchiveObjectInput, ArchiveObjectKind};
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedScope};

static CACHE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub type SignerKeyPairs = Vec<(Vec<u8>, Vec<u8>)>;

const SIGNED_PROOF_CACHE_VERSION: u32 = 1;

pub fn unhex_bytes(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub fn unhex_digest(text: &str) -> Option<[u8; 48]> {
    unhex_bytes(text)?.try_into().ok()
}

fn target_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR").filter(|value| !value.is_empty()) {
        return PathBuf::from(dir);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate parent directory")
        .parent()
        .expect("workspace root directory")
        .join("target")
}

pub fn m6_cache_dir() -> PathBuf {
    target_dir().join("tmp").join("m6-cache")
}

pub fn atomic_write_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("cache");
    let seq = CACHE_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}-{seq}", std::process::id()));
    let write_result = (|| -> std::io::Result<()> {
        fs::write(&tmp_path, bytes)?;
        #[allow(clippy::disallowed_methods)]
        match fs::rename(&tmp_path, path) {
            Ok(()) => Ok(()),
            Err(err) if cfg!(windows) && err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(path);
                #[allow(clippy::disallowed_methods)]
                fs::rename(&tmp_path, path)
            }
            Err(err) => Err(err),
        }
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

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
    hex(&sha384(&payload))
}

pub fn signed_proof_cache_key(scope: &HostedScope, not_before: u64, expiry: u64) -> String {
    signed_proof_cache_key_for(
        POSITIVE_PROOF,
        TEST_ONLY_STRICT_M6_DEVICE_KEY,
        TEST_ONLY_STRICT_M6_AGENT_KEY,
        scope,
        not_before,
        expiry,
    )
}

pub fn signed_proof_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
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
                "object_id": hex(&object.object_id),
                "bytes": hex(&object.bytes),
                "in_declared_closure": object.in_declared_closure,
            })
        })
        .collect::<Vec<_>>();
    let keys = signer_keys
        .iter()
        .map(|(alg, encoded)| {
            serde_json::json!({
                "alg": hex(alg),
                "public_key": hex(encoded),
            })
        })
        .collect::<Vec<_>>();
    let encoded_scope = signed.scope.encode_vec().expect("encode hosted scope");
    serde_json::to_vec(&serde_json::json!({
        "version": SIGNED_PROOF_CACHE_VERSION,
        "cache_key": cache_key,
        "scope": hex(&encoded_scope),
        "proof_bytes": hex(&signed.proof_bytes),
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

pub fn load_or_build_signed_proof_in<F>(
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
