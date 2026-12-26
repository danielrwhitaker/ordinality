//! Cross-process disk caches for M6 test fixtures and Linux offline isolation probes.

mod pilot_and_baseline;
#[cfg(test)]
mod tests;

use std::fs;
use std::path::{Path, PathBuf};

use crate::m6_export::{
    executable_on_path, hex_bytes, ord_binary, workspace_root, ProducedProof,
    LINUX_READ_ONLY_BOOTSTRAP,
};
use pqvcs_server_hosted::hosted_archive::{ArchiveObjectInput, ArchiveObjectKind};
use pqvcs_server_proofs::change_proof::{
    decode as decode_change_proof, object_closure_roots, sha384, RecordKind, W_NOT_BEFORE,
};
use pqvcs_server_proofs::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};
use pqvcs_server_sim_test_support::hosted::python_executable;
use pqvcs_server_sim_test_support::m6_signed_proof::trust_anchors_from_signer_keys;
pub(super) use pqvcs_server_sim_test_support::m6_signed_proof_cache::{
    atomic_write_file, unhex_bytes, unhex_digest,
};
pub(crate) use pqvcs_server_sim_test_support::m6_signed_proof_cache::{
    m6_cache_dir, SignerKeyPairs,
};
use pqvcs_wire::hosted_enrollment::EvidenceClass;

pub(crate) use pilot_and_baseline::{
    current_local_baseline_cache_key, load_or_produce_local_baseline_in,
    load_or_produce_pilot_production_in, PilotProduction,
};

pub(crate) type LinuxUnshareCandidate = Option<(Vec<String>, &'static str)>;

const PRODUCED_PROOF_CACHE_VERSION: u32 = 2;
const LINUX_UNSHARE_CACHE_VERSION: u32 = 1;

pub(crate) fn run_parallel_pair<A: Send, B: Send>(
    first: impl FnOnce() -> A + Send,
    second: impl FnOnce() -> B + Send,
) -> (A, B) {
    std::thread::scope(|scope| {
        let first_handle = scope.spawn(first);
        let second_handle = scope.spawn(second);
        (
            first_handle.join().expect("parallel replay thread 1"),
            second_handle.join().expect("parallel replay thread 2"),
        )
    })
}
pub(crate) fn warrant_eval_time(proof_bytes: &[u8]) -> Option<String> {
    let envelope = decode_change_proof(proof_bytes).ok()?;
    let warrant = envelope.record(RecordKind::Warrant)?;
    (warrant.bool(1) == Some(true)).then(|| warrant.uint(W_NOT_BEFORE))??;
    warrant.uint(W_NOT_BEFORE).map(|ms| ms.to_string())
}

pub(super) fn evidence_object(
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

pub(super) fn produced_proof_cache_path(cache_dir: &Path, ord_sha384_hex: &str) -> PathBuf {
    cache_dir.join(format!(
        "produced-proof-v{PRODUCED_PROOF_CACHE_VERSION}-{ord_sha384_hex}.json"
    ))
}

pub(super) fn serialize_produced_proof_fields(
    produced: &ProducedProof,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) -> serde_json::Value {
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
    serde_json::json!({
        "proof_bytes": hex_bytes(&produced.proof_bytes),
        "objects": objects,
        "signer_keys": keys,
        "signer_files": signer_files,
        "original_verify_stdout": hex_bytes(&produced.original_verify_stdout),
        "create_stdout": hex_bytes(&produced.create_stdout),
        "stderr_bytes": hex_bytes(&produced.stderr_bytes),
        "ord_invocations": produced.ord_invocations,
    })
}

pub(super) fn deserialize_produced_proof_fields(
    value: &serde_json::Value,
) -> Option<ProducedProof> {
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
    let mut fields = serialize_produced_proof_fields(produced, signer_keys);
    let map = fields.as_object_mut().expect("produced proof JSON object");
    map.insert(
        "version".to_owned(),
        serde_json::json!(PRODUCED_PROOF_CACHE_VERSION),
    );
    map.insert("ord_sha384".to_owned(), serde_json::json!(ord_sha384_hex));
    serde_json::to_vec(&fields).unwrap()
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

pub(crate) fn file_sha384_hex(path: &Path) -> String {
    let bytes =
        fs::read(path).unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    hex_bytes(&sha384(&bytes))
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

pub(super) fn linux_unshare_cache_key_for(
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

pub(super) fn linux_unshare_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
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
