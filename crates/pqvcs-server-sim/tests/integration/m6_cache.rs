//! Cross-process disk caches for M6 test fixtures and Linux offline isolation probes.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

use crate::common::hosted::python_executable;
use crate::common::m6_signed_proof::trust_anchors_from_signer_keys;
use crate::common::test_keys::{load_key_pair, TEST_ONLY_STRICT_M6_DEVICE_KEY};
use crate::m6_export::{
    executable_on_path, hex_bytes, ord_binary, workspace_root, ProducedProof,
    LINUX_READ_ONLY_BOOTSTRAP,
};
use crate::m6_pilot::PilotProduction;
use pqvcs_server_hosted::hosted_archive::{ArchiveObjectInput, ArchiveObjectKind};
use pqvcs_server_proofs::change_proof::{
    decode as decode_change_proof, object_closure_roots, sha384, RecordKind, W_NOT_BEFORE,
};
use pqvcs_server_proofs::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};
use pqvcs_wire::hosted_enrollment::EvidenceClass;

static CACHE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) type SignerKeyPairs = Vec<(Vec<u8>, Vec<u8>)>;
pub(crate) type LinuxUnshareCandidate = Option<(Vec<String>, &'static str)>;

const PRODUCED_PROOF_CACHE_VERSION: u32 = 2;
const LINUX_UNSHARE_CACHE_VERSION: u32 = 1;
const PILOT_PRODUCTION_CACHE_VERSION: u32 = 1;
const LOCAL_BASELINE_CACHE_VERSION: u32 = 1;
pub(crate) const LOCAL_BASELINE_SUMMARY_FILE: &str = "m6-local-baseline-summary.json";

pub(crate) fn unhex_bytes(text: &str) -> Option<Vec<u8>> {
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

pub(crate) fn unhex_digest(text: &str) -> Option<[u8; 48]> {
    unhex_bytes(text)?.try_into().ok()
}

pub(crate) fn warrant_eval_time(proof_bytes: &[u8]) -> Option<String> {
    let envelope = decode_change_proof(proof_bytes).ok()?;
    let warrant = envelope.record(RecordKind::Warrant)?;
    (warrant.bool(1) == Some(true)).then(|| warrant.uint(W_NOT_BEFORE))??;
    warrant.uint(W_NOT_BEFORE).map(|ms| ms.to_string())
}

fn evidence_object(
    name: &str,
    kind: ArchiveObjectKind,
    class: EvidenceClass,
    bytes: &[u8],
    in_declared_closure: bool,
) -> ArchiveObjectInput {
    ArchiveObjectInput {
        name: name.to_owned(),
        kind,
        class,
        object_id: sha384(bytes),
        bytes: bytes.to_vec(),
        in_declared_closure,
    }
}

pub(crate) fn archive_objects_for_proof(
    work: &Path,
    proof_bytes: &[u8],
) -> Vec<ArchiveObjectInput> {
    let mut source = SliceBundleBytes::new(proof_bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();
    let roots = object_closure_roots(&bundle.envelope);
    assert!(
        !roots.is_empty(),
        "generated proof must declare external object closure roots"
    );

    let mut objects = Vec::new();
    for object_id in &roots {
        let hex = hex_bytes(object_id);
        let store_path = work
            .join(".ord/objects/sha384")
            .join(&hex[..2])
            .join(&hex[2..]);
        let bytes = fs::read(&store_path).unwrap_or_else(|error| {
            panic!("read closure object {}: {error}", store_path.display())
        });
        assert_eq!(sha384(&bytes), *object_id, "store object digest mismatch");
        objects.push(evidence_object(
            &format!("objects/{hex}"),
            ArchiveObjectKind::Dependency,
            EvidenceClass::DependencyObjects,
            &bytes,
            true,
        ));
    }

    if let Some(policy) = bundle
        .envelope
        .record(RecordKind::Policy)
        .and_then(|record| record.bytes(4))
        .filter(|bytes| !bytes.is_empty())
    {
        objects.push(evidence_object(
            "evidence/canonical-policy.bin",
            ArchiveObjectKind::Policy,
            EvidenceClass::PolicyReleases,
            policy,
            false,
        ));
    }
    if let Some(receipt) = bundle
        .envelope
        .record(RecordKind::Publication)
        .and_then(|record| record.bytes(8))
        .filter(|bytes| !bytes.is_empty())
    {
        objects.push(evidence_object(
            "evidence/publication-receipt.bin",
            ArchiveObjectKind::WitnessEvidence,
            EvidenceClass::WitnessEvidence,
            receipt,
            false,
        ));
    }
    objects.sort_by(|left, right| left.name.cmp(&right.name));
    objects
}

pub(crate) fn copy_tree(source: &Path, target: &Path) {
    fs::create_dir_all(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let destination = target.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), &destination).unwrap();
            let mut permissions = fs::metadata(&destination).unwrap().permissions();
            #[cfg(not(unix))]
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                permissions.set_mode(0o644);
            }
            fs::set_permissions(destination, permissions).unwrap();
        }
    }
}

pub(crate) fn remove_first_object_root_file(directory: &Path) {
    let object = fs::read_dir(directory.join("objects"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::remove_file(object).unwrap();
}

pub(crate) fn alter_first_object_root_file(directory: &Path) {
    let object = fs::read_dir(directory.join("objects"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut bytes = fs::read(&object).unwrap();
    bytes[0] ^= 1;
    fs::write(object, bytes).unwrap();
}

pub(crate) fn collect_signer_files(repo: &Path) -> Vec<(String, Vec<u8>)> {
    let signers_dir = repo.join(".ord/signers");
    let mut files = Vec::new();
    for entry in fs::read_dir(&signers_dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_file() {
            files.push((
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(&path).unwrap(),
            ));
        }
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files
}

pub(crate) fn write_signer_files(files: &[(String, Vec<u8>)], directory: &Path) {
    fs::create_dir_all(directory).unwrap();
    for (name, bytes) in files {
        fs::write(directory.join(name), bytes).unwrap();
    }
}

pub(crate) fn target_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR").filter(|value| !value.is_empty()) {
        return PathBuf::from(dir);
    }
    workspace_root().join("target")
}

pub(crate) fn target_tmp_dir() -> PathBuf {
    target_dir().join("tmp")
}

pub(crate) fn m6_cache_dir() -> PathBuf {
    target_tmp_dir().join("m6-cache")
}

pub(crate) fn atomic_write_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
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

fn produced_proof_cache_path(cache_dir: &Path, ord_sha384_hex: &str) -> PathBuf {
    cache_dir.join(format!(
        "produced-proof-v{PRODUCED_PROOF_CACHE_VERSION}-{ord_sha384_hex}.json"
    ))
}

fn serialize_produced_proof_fields(
    produced: &ProducedProof,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) -> serde_json::Map<String, serde_json::Value> {
    let objects = produced
        .objects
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
    let signer_files = produced
        .signer_files
        .iter()
        .map(|(name, bytes)| {
            serde_json::json!({
                "name": name,
                "bytes": hex_bytes(bytes),
            })
        })
        .collect::<Vec<_>>();
    let mut map = serde_json::Map::new();
    map.insert(
        "proof_bytes".to_owned(),
        serde_json::Value::String(hex_bytes(&produced.proof_bytes)),
    );
    map.insert("objects".to_owned(), serde_json::Value::Array(objects));
    map.insert("signer_keys".to_owned(), serde_json::Value::Array(keys));
    map.insert(
        "signer_files".to_owned(),
        serde_json::Value::Array(signer_files),
    );
    map.insert(
        "original_verify_stdout".to_owned(),
        serde_json::Value::String(hex_bytes(&produced.original_verify_stdout)),
    );
    map.insert(
        "create_stdout".to_owned(),
        serde_json::Value::String(hex_bytes(&produced.create_stdout)),
    );
    map.insert(
        "stderr_bytes".to_owned(),
        serde_json::Value::String(hex_bytes(&produced.stderr_bytes)),
    );
    map.insert(
        "ord_invocations".to_owned(),
        serde_json::json!(produced.ord_invocations),
    );
    map
}

fn deserialize_produced_proof_fields(value: &serde_json::Value) -> Option<ProducedProof> {
    let proof_bytes = unhex_bytes(value.get("proof_bytes")?.as_str()?)?;
    let raw_objects = value.get("objects")?.as_array()?;
    let mut objects = Vec::with_capacity(raw_objects.len());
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
        objects.push(ArchiveObjectInput {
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
    let trust_anchors = trust_anchors_from_signer_keys(&signer_keys, true)?;
    let raw_signer_files = value.get("signer_files")?.as_array()?;
    let mut signer_files = Vec::with_capacity(raw_signer_files.len());
    for entry in raw_signer_files {
        let name = entry.get("name")?.as_str()?.to_owned();
        let bytes = unhex_bytes(entry.get("bytes")?.as_str()?)?;
        signer_files.push((name, bytes));
    }
    let original_verify_stdout = unhex_bytes(value.get("original_verify_stdout")?.as_str()?)?;
    let create_stdout = unhex_bytes(value.get("create_stdout")?.as_str()?)?;
    let stderr_bytes = unhex_bytes(value.get("stderr_bytes")?.as_str()?)?;
    let ord_invocations = usize::try_from(value.get("ord_invocations")?.as_u64()?).ok()?;
    Some(ProducedProof {
        proof_bytes,
        objects,
        trust_anchors,
        signer_files,
        original_verify_stdout,
        create_stdout,
        stderr_bytes,
        ord_invocations,
    })
}

fn serialize_produced_proof_cache(
    ord_sha384_hex: &str,
    produced: &ProducedProof,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let mut map = serialize_produced_proof_fields(produced, signer_keys);
    map.insert(
        "version".to_owned(),
        serde_json::json!(PRODUCED_PROOF_CACHE_VERSION),
    );
    map.insert(
        "ord_sha384".to_owned(),
        serde_json::Value::String(ord_sha384_hex.to_owned()),
    );
    serde_json::to_vec(&serde_json::Value::Object(map)).unwrap()
}

fn deserialize_produced_proof_cache(
    bytes: &[u8],
    expected_ord_sha384_hex: &str,
) -> Option<ProducedProof> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let version = value.get("version")?.as_u64()?;
    if version != u64::from(PRODUCED_PROOF_CACHE_VERSION) {
        return None;
    }
    if value.get("ord_sha384")?.as_str()? != expected_ord_sha384_hex {
        return None;
    }
    deserialize_produced_proof_fields(&value)
}

pub(crate) fn load_or_produce_real_proof_in<F>(
    cache_dir: &Path,
    ord_sha384_hex: &str,
    produce: F,
) -> ProducedProof
where
    F: FnOnce() -> (ProducedProof, SignerKeyPairs),
{
    let cache_path = produced_proof_cache_path(cache_dir, ord_sha384_hex);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) = deserialize_produced_proof_cache(&bytes, ord_sha384_hex)
    {
        return cached;
    }
    let (produced, signer_keys) = produce();
    let encoded = serialize_produced_proof_cache(ord_sha384_hex, &produced, &signer_keys);
    let _ = atomic_write_file(&cache_path, &encoded);
    produced
}

pub(crate) fn pilot_production_cache_key(
    ord_sha384_hex: &str,
    agent_helper_sha384_hex: &str,
) -> String {
    let payload = serde_json::to_vec(&serde_json::json!({
        "version": PILOT_PRODUCTION_CACHE_VERSION,
        "ord_sha384": ord_sha384_hex,
        "agent_helper_sha384": agent_helper_sha384_hex,
    }))
    .unwrap();
    hex_bytes(&sha384(&payload))
}

fn pilot_production_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "pilot-production-v{PILOT_PRODUCTION_CACHE_VERSION}-{cache_key}.json"
    ))
}

fn serialize_pilot_production_cache(
    cache_key: &str,
    ord_sha384_hex: &str,
    agent_helper_sha384_hex: &str,
    pilot: &PilotProduction,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let produced_json = serde_json::Value::Object(serialize_produced_proof_fields(
        &pilot.produced,
        signer_keys,
    ));
    serde_json::to_vec(&serde_json::json!({
        "version": PILOT_PRODUCTION_CACHE_VERSION,
        "cache_key": cache_key,
        "ord_sha384": ord_sha384_hex,
        "agent_helper_sha384": agent_helper_sha384_hex,
        "produced": produced_json,
        "positive_create": pilot.positive_create,
        "refusal": pilot.refusal,
        "refusal_bytes": hex_bytes(&pilot.refusal_bytes),
        "agent_wrapper_exit_code": pilot.agent_wrapper_exit_code,
        "negative_exit_code": pilot.negative_exit_code,
        "verify_exit_code": pilot.verify_exit_code,
    }))
    .unwrap()
}

fn deserialize_pilot_production_cache(
    bytes: &[u8],
    expected_cache_key: &str,
    expected_ord_sha384_hex: &str,
    expected_agent_helper_sha384_hex: &str,
) -> Option<PilotProduction> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let version = value.get("version")?.as_u64()?;
    if version != u64::from(PILOT_PRODUCTION_CACHE_VERSION) {
        return None;
    }
    if value.get("cache_key")?.as_str()? != expected_cache_key {
        return None;
    }
    if value.get("ord_sha384")?.as_str()? != expected_ord_sha384_hex {
        return None;
    }
    if value.get("agent_helper_sha384")?.as_str()? != expected_agent_helper_sha384_hex {
        return None;
    }
    let produced = deserialize_produced_proof_fields(value.get("produced")?)?;
    let positive_create = value.get("positive_create")?.clone();
    let refusal = value.get("refusal")?.clone();
    let refusal_bytes = unhex_bytes(value.get("refusal_bytes")?.as_str()?)?;
    if serde_json::from_slice::<serde_json::Value>(&produced.create_stdout)
        .ok()
        .as_ref()
        != Some(&positive_create)
    {
        return None;
    }
    if serde_json::from_slice::<serde_json::Value>(&refusal_bytes)
        .ok()
        .as_ref()
        != Some(&refusal)
    {
        return None;
    }
    let agent_wrapper_exit_code =
        i32::try_from(value.get("agent_wrapper_exit_code")?.as_i64()?).ok()?;
    let negative_exit_code = i32::try_from(value.get("negative_exit_code")?.as_i64()?).ok()?;
    let verify_exit_code = i32::try_from(value.get("verify_exit_code")?.as_i64()?).ok()?;
    Some(PilotProduction {
        produced,
        positive_create,
        refusal,
        refusal_bytes,
        agent_wrapper_exit_code,
        negative_exit_code,
        verify_exit_code,
    })
}

pub(crate) fn load_or_produce_pilot_production_in<F>(
    cache_dir: &Path,
    ord_sha384_hex: &str,
    agent_helper_sha384_hex: &str,
    produce: F,
) -> PilotProduction
where
    F: FnOnce() -> (PilotProduction, SignerKeyPairs),
{
    let cache_key = pilot_production_cache_key(ord_sha384_hex, agent_helper_sha384_hex);
    let cache_path = pilot_production_cache_path(cache_dir, &cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) = deserialize_pilot_production_cache(
            &bytes,
            &cache_key,
            ord_sha384_hex,
            agent_helper_sha384_hex,
        )
    {
        return cached;
    }
    let (pilot, signer_keys) = produce();
    let encoded = serialize_pilot_production_cache(
        &cache_key,
        ord_sha384_hex,
        agent_helper_sha384_hex,
        &pilot,
        &signer_keys,
    );
    let _ = atomic_write_file(&cache_path, &encoded);
    pilot
}

pub(crate) fn file_sha384_hex(path: &Path) -> String {
    let bytes =
        fs::read(path).unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    hex_bytes(&sha384(&bytes))
}

pub(crate) struct LocalBaselineCacheInputs<'a> {
    pub(crate) ord_sha384: &'a str,
    pub(crate) local_baseline_py_sha384: &'a str,
    pub(crate) demo_contract_py_sha384: &'a str,
    pub(crate) harness_common_py_sha384: &'a str,
    pub(crate) offline_runner: Option<&'a str>,
}

pub(crate) fn local_baseline_cache_key(inputs: &LocalBaselineCacheInputs<'_>) -> String {
    let payload = serde_json::to_vec(&serde_json::json!({
        "version": LOCAL_BASELINE_CACHE_VERSION,
        "ord_sha384": inputs.ord_sha384,
        "local_baseline_py_sha384": inputs.local_baseline_py_sha384,
        "demo_contract_py_sha384": inputs.demo_contract_py_sha384,
        "harness_common_py_sha384": inputs.harness_common_py_sha384,
        "offline_runner": inputs.offline_runner,
    }))
    .unwrap();
    hex_bytes(&sha384(&payload))
}

fn local_baseline_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "local-baseline-v{LOCAL_BASELINE_CACHE_VERSION}-{cache_key}.json"
    ))
}

fn serialize_local_baseline_cache(
    cache_key: &str,
    inputs: &LocalBaselineCacheInputs<'_>,
    summary_bytes: &[u8],
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "version": LOCAL_BASELINE_CACHE_VERSION,
        "cache_key": cache_key,
        "ord_sha384": inputs.ord_sha384,
        "local_baseline_py_sha384": inputs.local_baseline_py_sha384,
        "demo_contract_py_sha384": inputs.demo_contract_py_sha384,
        "harness_common_py_sha384": inputs.harness_common_py_sha384,
        "offline_runner": inputs.offline_runner,
        "summary_sha384": hex_bytes(&sha384(summary_bytes)),
        "summary_bytes": hex_bytes(summary_bytes),
    }))
    .unwrap()
}

fn deserialize_local_baseline_cache(
    bytes: &[u8],
    expected_cache_key: &str,
    expected_inputs: &LocalBaselineCacheInputs<'_>,
) -> Option<(serde_json::Value, Vec<u8>)> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let version = value.get("version")?.as_u64()?;
    if version != u64::from(LOCAL_BASELINE_CACHE_VERSION) {
        return None;
    }
    if value.get("cache_key")?.as_str()? != expected_cache_key {
        return None;
    }
    if value.get("ord_sha384")?.as_str()? != expected_inputs.ord_sha384 {
        return None;
    }
    if value.get("local_baseline_py_sha384")?.as_str()? != expected_inputs.local_baseline_py_sha384
    {
        return None;
    }
    if value.get("demo_contract_py_sha384")?.as_str()? != expected_inputs.demo_contract_py_sha384 {
        return None;
    }
    if value.get("harness_common_py_sha384")?.as_str()? != expected_inputs.harness_common_py_sha384
    {
        return None;
    }
    let cached_runner = match value.get("offline_runner")? {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.as_str()),
        _ => return None,
    };
    if cached_runner != expected_inputs.offline_runner {
        return None;
    }
    let expected_summary_digest = unhex_digest(value.get("summary_sha384")?.as_str()?)?;
    let summary_bytes = unhex_bytes(value.get("summary_bytes")?.as_str()?)?;
    if sha384(&summary_bytes) != expected_summary_digest {
        return None;
    }
    let summary: serde_json::Value = serde_json::from_slice(&summary_bytes).ok()?;
    if !summary.is_object() {
        return None;
    }
    Some((summary, summary_bytes))
}

pub(crate) fn load_or_run_local_baseline_in<F>(
    cache_dir: &Path,
    archive_dir: &Path,
    inputs: &LocalBaselineCacheInputs<'_>,
    produce: F,
) -> serde_json::Value
where
    F: FnOnce() -> (serde_json::Value, Vec<u8>),
{
    let cache_key = local_baseline_cache_key(inputs);
    let cache_path = local_baseline_cache_path(cache_dir, &cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some((summary, summary_bytes)) =
            deserialize_local_baseline_cache(&bytes, &cache_key, inputs)
    {
        fs::create_dir_all(archive_dir).unwrap_or_else(|error| {
            panic!(
                "failed to create baseline archive directory {}: {error}",
                archive_dir.display()
            )
        });
        let summary_path = archive_dir.join(LOCAL_BASELINE_SUMMARY_FILE);
        fs::write(&summary_path, &summary_bytes).unwrap_or_else(|error| {
            panic!(
                "failed to materialize cached baseline summary {}: {error}",
                summary_path.display()
            )
        });
        return summary;
    }
    let (summary, summary_bytes) = produce();
    let encoded = serialize_local_baseline_cache(&cache_key, inputs, &summary_bytes);
    let _ = atomic_write_file(&cache_path, &encoded);
    summary
}

fn file_fingerprint(path: &Path) -> std::io::Result<serde_json::Value> {
    let meta = fs::metadata(path)?;
    let modified = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok());
    let mtime_secs = modified.map(|d| d.as_secs());
    let mtime_nanos = modified.map(|d| d.subsec_nanos());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(serde_json::json!({
            "path": path.to_string_lossy(),
            "len": meta.len(),
            "mtime_secs": mtime_secs,
            "mtime_nanos": mtime_nanos,
            "dev": meta.dev(),
            "ino": meta.ino(),
            "ctime": meta.ctime(),
            "ctime_nsec": meta.ctime_nsec(),
        }))
    }
    #[cfg(not(unix))]
    {
        Ok(serde_json::json!({
            "path": path.to_string_lossy(),
            "len": meta.len(),
            "mtime_secs": mtime_secs,
            "mtime_nanos": mtime_nanos,
        }))
    }
}

pub(crate) fn ord_binary_sha384_hex_in(cache_dir: &Path, binary: &Path) -> String {
    let fingerprint = file_fingerprint(binary).ok();
    let sidecar_path = cache_dir.join(format!(
        "ord-binary-digest-v{PRODUCED_PROOF_CACHE_VERSION}.json"
    ));
    if let (Some(expected_fp), Ok(bytes)) = (&fingerprint, fs::read(&sidecar_path))
        && let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && value.get("version").and_then(serde_json::Value::as_u64)
            == Some(u64::from(PRODUCED_PROOF_CACHE_VERSION))
        && value.get("fingerprint") == Some(expected_fp)
        && let Some(digest) = value.get("sha384").and_then(serde_json::Value::as_str)
        && unhex_digest(digest).is_some()
    {
        return digest.to_owned();
    }
    let bytes = fs::read(binary)
        .unwrap_or_else(|error| panic!("failed to read ord binary {}: {error}", binary.display()));
    let digest = hex_bytes(&sha384(&bytes));
    if let Some(fp) = fingerprint {
        let encoded = serde_json::to_vec(&serde_json::json!({
            "version": PRODUCED_PROOF_CACHE_VERSION,
            "fingerprint": fp,
            "sha384": digest,
        }))
        .unwrap();
        let _ = atomic_write_file(&sidecar_path, &encoded);
    }
    digest
}

pub(crate) fn ord_binary_sha384_hex() -> String {
    let binary = ord_binary();
    ord_binary_sha384_hex_in(&m6_cache_dir(), &binary)
}

fn resolve_executable_path(program: &str) -> String {
    let path = Path::new(program);
    if path.components().count() > 1 || path.is_absolute() {
        program.to_owned()
    } else {
        executable_on_path(program)
            .map(|resolved| resolved.to_string_lossy().into_owned())
            .unwrap_or_else(|| program.to_owned())
    }
}

fn linux_unshare_cache_key_for(
    unshare: Option<&Path>,
    mount: Option<&Path>,
    python: &str,
    python_resolved: &str,
    bootstrap_sha384_hex: &str,
) -> String {
    let key_payload = serde_json::to_vec(&serde_json::json!({
        "version": LINUX_UNSHARE_CACHE_VERSION,
        "unshare": unshare.map(|path| path.to_string_lossy().into_owned()),
        "mount": mount.map(|path| path.to_string_lossy().into_owned()),
        "python": python,
        "python_resolved": python_resolved,
        "bootstrap_sha384": bootstrap_sha384_hex,
    }))
    .unwrap();
    hex_bytes(&sha384(&key_payload))
}

pub(crate) fn current_linux_unshare_cache_key() -> String {
    let unshare = executable_on_path("unshare");
    let mount = executable_on_path("mount");
    let python = python_executable();
    let python_resolved = resolve_executable_path(&python);
    let bootstrap_sha384_hex = hex_bytes(&sha384(LINUX_READ_ONLY_BOOTSTRAP.as_bytes()));
    linux_unshare_cache_key_for(
        unshare.as_deref(),
        mount.as_deref(),
        &python,
        &python_resolved,
        &bootstrap_sha384_hex,
    )
}

fn linux_unshare_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "linux-unshare-v{LINUX_UNSHARE_CACHE_VERSION}-{cache_key}.json"
    ))
}

fn static_linux_unshare_label(label: &str) -> Option<&'static str> {
    match label {
        "linux-unshare-user-net" => Some("linux-unshare-user-net"),
        "linux-unshare-net" => Some("linux-unshare-net"),
        _ => None,
    }
}

fn serialize_linux_unshare_cache(cache_key: &str, candidate: &LinuxUnshareCandidate) -> Vec<u8> {
    let candidate_json = match candidate {
        Some((prefix, label)) => serde_json::json!({
            "prefix": prefix,
            "label": label,
        }),
        None => serde_json::Value::Null,
    };
    serde_json::to_vec(&serde_json::json!({
        "version": LINUX_UNSHARE_CACHE_VERSION,
        "cache_key": cache_key,
        "candidate": candidate_json,
    }))
    .unwrap()
}

fn deserialize_linux_unshare_cache(
    bytes: &[u8],
    expected_key: &str,
) -> Option<LinuxUnshareCandidate> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let version = value.get("version")?.as_u64()?;
    if version != u64::from(LINUX_UNSHARE_CACHE_VERSION) {
        return None;
    }
    if value.get("cache_key")?.as_str()? != expected_key {
        return None;
    }
    let candidate = value.get("candidate")?;
    if candidate.is_null() {
        return Some(None);
    }
    let prefix = candidate
        .get("prefix")?
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    if prefix.is_empty() {
        return None;
    }
    let label = static_linux_unshare_label(candidate.get("label")?.as_str()?)?;
    Some(Some((prefix, label)))
}

pub(crate) fn load_or_probe_linux_unshare_candidate_in<F>(
    cache_dir: &Path,
    cache_key: &str,
    probe: F,
) -> LinuxUnshareCandidate
where
    F: FnOnce() -> LinuxUnshareCandidate,
{
    let cache_path = linux_unshare_cache_path(cache_dir, cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) = deserialize_linux_unshare_cache(&bytes, cache_key)
    {
        return cached;
    }
    let probed = probe();
    let encoded = serialize_linux_unshare_cache(cache_key, &probed);
    let _ = atomic_write_file(&cache_path, &encoded);
    probed
}

#[test]
fn linux_unshare_disk_cache_persists_some_and_none_and_recovers_from_corruption() {
    let dir = crate::m6_export::TestDir::new("linux-unshare-disk-cache");
    let key_some = linux_unshare_cache_key_for(
        Some(Path::new("/usr/bin/unshare")),
        Some(Path::new("/usr/bin/mount")),
        "python3",
        "/usr/bin/python3",
        "bootstrap-hash-a",
    );
    let key_none = linux_unshare_cache_key_for(
        Some(Path::new("/usr/bin/unshare")),
        Some(Path::new("/usr/bin/mount")),
        "python3",
        "/usr/bin/python3",
        "bootstrap-hash-b",
    );
    assert_ne!(key_some, key_none);

    let mut some_probes = 0usize;
    let expected = Some((
        vec!["/usr/bin/unshare".to_owned(), "--net".to_owned()],
        "linux-unshare-net",
    ));
    let first = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        some_probes += 1;
        expected.clone()
    });
    assert_eq!(first, expected);
    assert_eq!(some_probes, 1);

    let second = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        some_probes += 1;
        panic!("disk cache hit must not re-run probe");
    });
    assert_eq!(second, expected);
    assert_eq!(some_probes, 1);

    // Corrupt the cache file and verify fallback + atomic overwrite.
    let some_path = linux_unshare_cache_path(dir.path(), &key_some);
    fs::write(&some_path, b"{not valid json").unwrap();
    let recovered = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        some_probes += 1;
        expected.clone()
    });
    assert_eq!(recovered, expected);
    assert_eq!(some_probes, 2);
    let after_recovery = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        panic!("repaired cache file must be reused");
    });
    assert_eq!(after_recovery, expected);

    // Negative probe caching (None) persists across reads.
    let mut none_probes = 0usize;
    assert_eq!(
        load_or_probe_linux_unshare_candidate_in(dir.path(), &key_none, || {
            none_probes += 1;
            None
        }),
        None
    );
    assert_eq!(
        load_or_probe_linux_unshare_candidate_in(dir.path(), &key_none, || {
            none_probes += 1;
            panic!("negative probe must stay cached as None");
        }),
        None
    );
    assert_eq!(none_probes, 1);
}

fn synthetic_produced_proof_with_signer_keys() -> (ProducedProof, SignerKeyPairs) {
    static DEVICE_SIGNER_KEY: LazyLock<(Vec<u8>, Vec<u8>)> = LazyLock::new(|| {
        let pair = load_key_pair(TEST_ONLY_STRICT_M6_DEVICE_KEY);
        let public = pair.public();
        (public.alg().id().to_vec(), public.encode())
    });

    let signer_keys = vec![DEVICE_SIGNER_KEY.clone()];
    let trust_anchors =
        trust_anchors_from_signer_keys(&signer_keys, true).expect("synthetic trust anchors");
    let dependency_bytes = b"synthetic-dependency-object";
    let dependency_id = sha384(dependency_bytes);
    let objects = vec![
        evidence_object(
            "evidence/canonical-policy.bin",
            ArchiveObjectKind::Policy,
            EvidenceClass::PolicyReleases,
            b"synthetic-canonical-policy",
            false,
        ),
        evidence_object(
            &format!("objects/{}", hex_bytes(&dependency_id)),
            ArchiveObjectKind::Dependency,
            EvidenceClass::DependencyObjects,
            dependency_bytes,
            true,
        ),
    ];

    (
        ProducedProof {
            proof_bytes: b"synthetic-produced-proof-bytes".to_vec(),
            objects,
            trust_anchors,
            signer_files: vec![("device.pub".to_owned(), b"synthetic-signer-file".to_vec())],
            original_verify_stdout: br#"{"ok":true,"synthetic":true}"#.to_vec(),
            create_stdout: br#"{"data":{"proof_path":"synthetic.ocp"}}"#.to_vec(),
            stderr_bytes: b"synthetic-stderr\n".to_vec(),
            ord_invocations: 3,
        },
        signer_keys,
    )
}

#[test]
fn produced_proof_disk_cache_round_trips_recovers_from_corruption_and_invalidates_on_digest_change()
{
    let dir = crate::m6_export::TestDir::new("produced-proof-disk-cache");
    let digest_a = hex_bytes(&sha384(b"ord-binary-v1"));
    let digest_b = hex_bytes(&sha384(b"ord-binary-v2"));

    let mut produce_calls = 0usize;
    let first = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        produce_calls += 1;
        synthetic_produced_proof_with_signer_keys()
    });
    assert_eq!(produce_calls, 1);

    let second = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        produce_calls += 1;
        panic!("warm ProducedProof disk cache must not re-run producer");
    });
    assert_eq!(produce_calls, 1);
    assert_eq!(second.proof_bytes, first.proof_bytes);
    assert_eq!(second.objects, first.objects);
    assert_eq!(second.original_verify_stdout, first.original_verify_stdout);
    assert_eq!(second.create_stdout, first.create_stdout);
    assert_eq!(second.stderr_bytes, first.stderr_bytes);
    assert_eq!(second.ord_invocations, first.ord_invocations);

    // Corrupt entry triggers regeneration and atomic overwrite.
    let path_a = produced_proof_cache_path(dir.path(), &digest_a);
    fs::write(&path_a, b"corrupt-cache-bytes").unwrap();
    let recovered = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        produce_calls += 1;
        synthetic_produced_proof_with_signer_keys()
    });
    assert_eq!(produce_calls, 2);
    let reused = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        panic!("repaired ProducedProof cache entry must be reused");
    });
    assert_eq!(reused.proof_bytes, recovered.proof_bytes);

    // Different ord binary digest misses cache and writes a new entry.
    let rebuilt = load_or_produce_real_proof_in(dir.path(), &digest_b, || {
        produce_calls += 1;
        synthetic_produced_proof_with_signer_keys()
    });
    assert_eq!(produce_calls, 3);
    assert!(!rebuilt.proof_bytes.is_empty());
    assert!(produced_proof_cache_path(dir.path(), &digest_b).is_file());

    // Verify ord_binary_sha384_hex_in caches unchanged binary and invalidates on rebuild.
    let fake_ord = dir.path().join("fake-ord");
    fs::write(&fake_ord, b"ord-v1").unwrap();
    let hash_v1 = ord_binary_sha384_hex_in(dir.path(), &fake_ord);
    assert_eq!(hash_v1, hex_bytes(&sha384(b"ord-v1")));
    assert_eq!(ord_binary_sha384_hex_in(dir.path(), &fake_ord), hash_v1);
    fs::write(&fake_ord, b"ord-v2-rebuilt").unwrap();
    let hash_v2 = ord_binary_sha384_hex_in(dir.path(), &fake_ord);
    assert_eq!(hash_v2, hex_bytes(&sha384(b"ord-v2-rebuilt")));
    assert_ne!(hash_v1, hash_v2);
}

fn synthetic_pilot_production_with_signer_keys() -> (PilotProduction, SignerKeyPairs) {
    let (mut produced, signer_keys) = synthetic_produced_proof_with_signer_keys();
    let positive_create = serde_json::json!({
        "schema": "ordinality.cli.v1",
        "ok": true,
        "data": {
            "accepted": true,
            "code": "OK",
            "warrant_path": ".ord/proofs/warrants/synthetic.acw",
            "proof_path": ".ord/proofs/synthetic.ocp",
        }
    });
    produced.create_stdout = serde_json::to_vec(&positive_create).unwrap();
    produced.ord_invocations = 5;
    let refusal = serde_json::json!({
        "schema": "ordinality.cli.v1",
        "ok": false,
        "error": {
            "kind": "proof_refused",
            "accepted": false,
            "code": "ERR_ACW_SCOPE",
            "field": "warrant.paths",
            "path": "demo/out-of-scope.txt",
        }
    });
    let refusal_bytes = serde_json::to_vec(&refusal).unwrap();
    (
        PilotProduction {
            produced,
            positive_create,
            refusal,
            refusal_bytes,
            agent_wrapper_exit_code: 1,
            negative_exit_code: 1,
            verify_exit_code: 0,
        },
        signer_keys,
    )
}

#[test]
fn pilot_production_disk_cache_round_trips_recovers_from_corruption_and_invalidates_on_digest_change(
) {
    let dir = crate::m6_export::TestDir::new("pilot-production-disk-cache");
    let ord_v1 = hex_bytes(&sha384(b"ord-binary-v1"));
    let ord_v2 = hex_bytes(&sha384(b"ord-binary-v2"));
    let helper_v1 = hex_bytes(&sha384(b"agent-helper-v1"));
    let helper_v2 = hex_bytes(&sha384(b"agent-helper-v2"));

    let mut produce_calls = 0usize;
    let first = load_or_produce_pilot_production_in(dir.path(), &ord_v1, &helper_v1, || {
        produce_calls += 1;
        synthetic_pilot_production_with_signer_keys()
    });
    assert_eq!(produce_calls, 1);

    // Warm hit reuses cached PilotProduction without invoking producer.
    let second = load_or_produce_pilot_production_in(dir.path(), &ord_v1, &helper_v1, || {
        produce_calls += 1;
        panic!("warm PilotProduction disk cache must not re-run producer");
    });
    assert_eq!(produce_calls, 1);
    assert_eq!(second.produced.proof_bytes, first.produced.proof_bytes);
    assert_eq!(second.produced.objects, first.produced.objects);
    assert_eq!(second.produced.signer_files, first.produced.signer_files);
    assert_eq!(
        second.produced.original_verify_stdout,
        first.produced.original_verify_stdout
    );
    assert_eq!(second.produced.create_stdout, first.produced.create_stdout);
    assert_eq!(second.produced.stderr_bytes, first.produced.stderr_bytes);
    assert_eq!(
        second.produced.ord_invocations,
        first.produced.ord_invocations
    );
    assert_eq!(second.positive_create, first.positive_create);
    assert_eq!(second.refusal, first.refusal);
    assert_eq!(second.refusal_bytes, first.refusal_bytes);
    assert_eq!(
        second.agent_wrapper_exit_code,
        first.agent_wrapper_exit_code
    );
    assert_eq!(second.negative_exit_code, first.negative_exit_code);
    assert_eq!(second.verify_exit_code, first.verify_exit_code);

    // Corrupt JSON triggers regeneration and atomic overwrite.
    let key_v1 = pilot_production_cache_key(&ord_v1, &helper_v1);
    let path_v1 = pilot_production_cache_path(dir.path(), &key_v1);
    fs::write(&path_v1, b"{corrupt-pilot-cache").unwrap();
    let recovered = load_or_produce_pilot_production_in(dir.path(), &ord_v1, &helper_v1, || {
        produce_calls += 1;
        synthetic_pilot_production_with_signer_keys()
    });
    assert_eq!(produce_calls, 2);
    assert_eq!(recovered.refusal_bytes, first.refusal_bytes);

    // Tampered object digest inside cached JSON triggers regeneration.
    let mut cached_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&path_v1).unwrap()).unwrap();
    cached_json["produced"]["objects"][0]["bytes"] = serde_json::json!(hex_bytes(b"tampered"));
    fs::write(&path_v1, serde_json::to_vec(&cached_json).unwrap()).unwrap();
    let recovered_after_tamper =
        load_or_produce_pilot_production_in(dir.path(), &ord_v1, &helper_v1, || {
            produce_calls += 1;
            synthetic_pilot_production_with_signer_keys()
        });
    assert_eq!(produce_calls, 3);
    assert_eq!(
        recovered_after_tamper.produced.objects,
        first.produced.objects
    );
    let reused = load_or_produce_pilot_production_in(dir.path(), &ord_v1, &helper_v1, || {
        panic!("repaired PilotProduction cache entry must be reused");
    });
    assert_eq!(reused.produced.proof_bytes, first.produced.proof_bytes);

    // Changing ord binary digest invalidates the cache.
    let _ = load_or_produce_pilot_production_in(dir.path(), &ord_v2, &helper_v1, || {
        produce_calls += 1;
        synthetic_pilot_production_with_signer_keys()
    });
    assert_eq!(produce_calls, 4);

    // Changing AGENT_HELPER digest invalidates the cache.
    let _ = load_or_produce_pilot_production_in(dir.path(), &ord_v1, &helper_v2, || {
        produce_calls += 1;
        synthetic_pilot_production_with_signer_keys()
    });
    assert_eq!(produce_calls, 5);
}

#[test]
fn local_baseline_disk_cache_round_trips_materializes_summary_recovers_from_corruption_and_invalidates(
) {
    let dir = crate::m6_export::TestDir::new("local-baseline-disk-cache");
    let ord_v1 = hex_bytes(&sha384(b"ord-v1"));
    let ord_v2 = hex_bytes(&sha384(b"ord-v2"));
    let baseline_v1 = hex_bytes(&sha384(b"local-baseline-v1"));
    let baseline_v2 = hex_bytes(&sha384(b"local-baseline-v2"));
    let demo_v1 = hex_bytes(&sha384(b"demo-contract-v1"));
    let demo_v2 = hex_bytes(&sha384(b"demo-contract-v2"));
    let common_v1 = hex_bytes(&sha384(b"harness-common-v1"));
    let common_v2 = hex_bytes(&sha384(b"harness-common-v2"));

    let base_inputs = LocalBaselineCacheInputs {
        ord_sha384: &ord_v1,
        local_baseline_py_sha384: &baseline_v1,
        demo_contract_py_sha384: &demo_v1,
        harness_common_py_sha384: &common_v1,
        offline_runner: None,
    };

    let sample_summary = serde_json::json!({
        "passed": true,
        "hosted_configuration": "none",
        "scenarios": [1, 2, 3, 4],
        "offline_identical": true,
        "offline_isolation": "linux-unshare-user-net",
        "same_run_scope_refusal": {
            "code": "ERR_ACW_SCOPE",
            "offline_identical": true,
            "zero_mutations": {
                "durable_acceptance": [],
                "git_publication": [],
            },
        },
    });
    let sample_bytes = serde_json::to_vec(&sample_summary).unwrap();

    let mut runs = 0usize;
    let archive_1 = dir.path().join("archive-1");
    let first = load_or_run_local_baseline_in(dir.path(), &archive_1, &base_inputs, || {
        runs += 1;
        fs::create_dir_all(&archive_1).unwrap();
        fs::write(archive_1.join(LOCAL_BASELINE_SUMMARY_FILE), &sample_bytes).unwrap();
        (sample_summary.clone(), sample_bytes.clone())
    });
    assert_eq!(runs, 1);
    assert_eq!(first, sample_summary);

    // Warm hit skips producer and materializes m6-local-baseline-summary.json into a fresh archive dir.
    let archive_2 = dir.path().join("archive-2");
    let second = load_or_run_local_baseline_in(dir.path(), &archive_2, &base_inputs, || {
        runs += 1;
        panic!("warm local baseline disk cache must not re-run producer");
    });
    assert_eq!(runs, 1);
    assert_eq!(second, sample_summary);
    assert_eq!(
        fs::read(archive_2.join(LOCAL_BASELINE_SUMMARY_FILE)).unwrap(),
        sample_bytes
    );

    // Corrupt cache file triggers regeneration and atomic overwrite.
    let base_key = local_baseline_cache_key(&base_inputs);
    let base_path = local_baseline_cache_path(dir.path(), &base_key);
    fs::write(&base_path, b"not-json").unwrap();
    let archive_3 = dir.path().join("archive-3");
    let recovered = load_or_run_local_baseline_in(dir.path(), &archive_3, &base_inputs, || {
        runs += 1;
        fs::create_dir_all(&archive_3).unwrap();
        fs::write(archive_3.join(LOCAL_BASELINE_SUMMARY_FILE), &sample_bytes).unwrap();
        (sample_summary.clone(), sample_bytes.clone())
    });
    assert_eq!(runs, 2);
    assert_eq!(recovered, sample_summary);

    // Tampered summary bytes failing SHA-384 verification triggers regeneration.
    let mut cached_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&base_path).unwrap()).unwrap();
    cached_json["summary_bytes"] = serde_json::json!(hex_bytes(b"{\"passed\":false}"));
    fs::write(&base_path, serde_json::to_vec(&cached_json).unwrap()).unwrap();
    let archive_4 = dir.path().join("archive-4");
    let _ = load_or_run_local_baseline_in(dir.path(), &archive_4, &base_inputs, || {
        runs += 1;
        fs::create_dir_all(&archive_4).unwrap();
        fs::write(archive_4.join(LOCAL_BASELINE_SUMMARY_FILE), &sample_bytes).unwrap();
        (sample_summary.clone(), sample_bytes.clone())
    });
    assert_eq!(runs, 3);

    // Changing any cache key input invalidates the cache.
    let invalidation_cases = [
        LocalBaselineCacheInputs {
            ord_sha384: &ord_v2,
            ..base_inputs
        },
        LocalBaselineCacheInputs {
            local_baseline_py_sha384: &baseline_v2,
            ..base_inputs
        },
        LocalBaselineCacheInputs {
            demo_contract_py_sha384: &demo_v2,
            ..base_inputs
        },
        LocalBaselineCacheInputs {
            harness_common_py_sha384: &common_v2,
            ..base_inputs
        },
        LocalBaselineCacheInputs {
            offline_runner: Some("custom-offline-runner --net"),
            ..base_inputs
        },
    ];
    for (idx, inputs) in invalidation_cases.iter().enumerate() {
        let archive_n = dir.path().join(format!("archive-inv-{idx}"));
        let before = runs;
        let _ = load_or_run_local_baseline_in(dir.path(), &archive_n, inputs, || {
            runs += 1;
            fs::create_dir_all(&archive_n).unwrap();
            fs::write(archive_n.join(LOCAL_BASELINE_SUMMARY_FILE), &sample_bytes).unwrap();
            (sample_summary.clone(), sample_bytes.clone())
        });
        assert_eq!(runs, before + 1, "invalidation case {idx} must miss cache");
    }
}

/// Validates that `signers` resolves inside the staged working `directory`
/// (after canonicalizing symlinks and platform path aliases such as Windows
/// 8.3 short paths) and returns the relative path argument for `--trust-anchors`.
pub(crate) fn resolve_staged_trust_anchors(
    directory: &Path,
    signers: &Path,
) -> Result<String, String> {
    let canonical_dir = fs::canonicalize(directory).map_err(|err| {
        format!(
            "failed to canonicalize staged directory {}: {err}",
            directory.display()
        )
    })?;
    let candidate = if signers.is_absolute() {
        signers.to_path_buf()
    } else {
        directory.join(signers)
    };
    let canonical_signers = fs::canonicalize(&candidate).map_err(|err| {
        format!(
            "failed to canonicalize trust-anchors path {}: {err}",
            signers.display()
        )
    })?;
    let relative = canonical_signers
        .strip_prefix(&canonical_dir)
        .map_err(|_| {
            format!(
                "trust-anchors path is outside the staged working directory: {} (staged root: {})",
                signers.display(),
                directory.display()
            )
        })?;
    if relative.as_os_str().is_empty() {
        Ok(".".to_owned())
    } else {
        Ok(relative.to_string_lossy().into_owned())
    }
}

pub(crate) fn staged_trust_anchors_arg(directory: &Path, signers: &Path) -> String {
    resolve_staged_trust_anchors(directory, signers).unwrap_or_else(|err| panic!("{err}"))
}

#[test]
fn staged_trust_anchors_containment_and_escape_protection() {
    let root = crate::m6_export::TestDir::new("staged-anchors-root");
    let signers = root.path().join("signers");
    let nested = root.path().join("nested").join("signers");
    fs::create_dir_all(&signers).unwrap();
    fs::create_dir_all(&nested).unwrap();

    // Absolute and relative paths inside the staged working directory normalize to relative args.
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), &signers).unwrap(),
        "signers"
    );
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), Path::new("signers")).unwrap(),
        "signers"
    );
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), root.path()).unwrap(),
        "."
    );
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), &nested).unwrap(),
        Path::new("nested").join("signers").to_string_lossy()
    );

    // Sibling directory outside the staged working directory must fail closed.
    let outside = crate::m6_export::TestDir::new("staged-anchors-outside");
    let err = resolve_staged_trust_anchors(root.path(), outside.path()).unwrap_err();
    assert!(
        err.contains("outside the staged working directory"),
        "unexpected error: {err}"
    );

    // Parent traversal escaping the staged working directory must fail closed.
    let sibling_name = outside.path().file_name().unwrap();
    let traversal = Path::new("..").join(sibling_name);
    let err = resolve_staged_trust_anchors(root.path(), &traversal).unwrap_err();
    assert!(
        err.contains("outside the staged working directory"),
        "unexpected traversal error: {err}"
    );

    // Symlink inside the staged directory pointing outside must fail closed.
    #[cfg(unix)]
    {
        let link = root.path().join("escape-signers");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        let err = resolve_staged_trust_anchors(root.path(), &link).unwrap_err();
        assert!(
            err.contains("outside the staged working directory"),
            "unexpected symlink escape error: {err}"
        );
    }
}
