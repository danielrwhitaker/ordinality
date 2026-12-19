use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_server_core::change_proof::{
    object_closure_roots, sha384, ProofTrustAnchors, RecordKind, TrustedProofKey,
};
use pqvcs_server_core::hosted_archive::{ArchiveObjectInput, ArchiveObjectKind};
use pqvcs_server_core::hosted_enrollment::EvidenceClass;
use pqvcs_server_core::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pqvcs-hosted-service-proof-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.path());
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap());
        out.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap());
    }
    out
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn target_debug() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    for ancestor in exe.ancestors().skip(1) {
        if ancestor.file_name().is_some_and(|name| name == "debug") {
            return ancestor.to_path_buf();
        }
    }
    workspace_root().join("target/debug")
}

fn ord_binary() -> PathBuf {
    if let Some(path) =
        std::env::var_os("NEXTEST_BIN_EXE_ord").or_else(|| std::env::var_os("CARGO_BIN_EXE_ord"))
    {
        return PathBuf::from(path);
    }
    let binary = target_debug().join(if cfg!(windows) { "ord.exe" } else { "ord" });
    if !binary.is_file() {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        let status = Command::new(cargo)
            .args(["build", "--locked", "-p", "pqvcs-cli"])
            .current_dir(workspace_root())
            .status()
            .unwrap();
        assert!(status.success(), "cargo build -p pqvcs-cli failed");
    }
    assert!(
        binary.is_file(),
        "ord binary is missing at {}",
        binary.display()
    );
    binary
}

pub(crate) type RawTrustKey = (Vec<u8>, Vec<u8>);

pub(crate) struct ProducedProof {
    pub(crate) proof_bytes: Vec<u8>,
    #[allow(dead_code)]
    pub(crate) objects: Vec<ArchiveObjectInput>,
    #[allow(dead_code)]
    pub(crate) trust_anchors: ProofTrustAnchors,
    #[allow(dead_code)]
    pub(crate) trust_keys: Vec<RawTrustKey>,
    #[allow(dead_code)]
    pub(crate) replacement_proof_bytes: Vec<u8>,
}

fn load_repo_trust_anchors(work: &Path) -> (ProofTrustAnchors, Vec<RawTrustKey>) {
    let signers_dir = work.join(".sor/signers");
    let mut keys = Vec::new();
    let mut raw_keys = Vec::new();
    for entry in fs::read_dir(&signers_dir).expect("read .sor/signers") {
        let entry = entry.expect("signer entry");
        if !entry.file_type().expect("file type").is_file() {
            continue;
        }
        let bytes = fs::read(entry.path()).expect("read signer public key file");
        let pk_file = PublicKeyFile::decode(&bytes).expect("decode PublicKeyFile");
        let alg = pk_file.key.alg().id().to_vec();
        let pk = pk_file.key.encode();
        keys.push(TrustedProofKey::new(alg.clone(), pk.clone()).expect("trusted proof key"));
        raw_keys.push((alg, pk));
    }
    assert!(
        !keys.is_empty(),
        "expected at least one enrolled signer key"
    );
    let anchors = ProofTrustAnchors::new(keys)
        .expect("trust anchors")
        .with_verifier(pqvcs_hosted_service::kernel_proof_verifier());
    (anchors, raw_keys)
}

fn ord_in(work: &Path, keys: &Path, sign_keys: &Path, args: &[&str]) -> Output {
    Command::new(ord_binary())
        .args(args)
        .current_dir(work)
        .env("PQVCS_KEY_DIR", keys)
        .env("PQVCS_SIGN_KEY_DIR", sign_keys)
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .output()
        .unwrap()
}

fn run_git(work: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(work)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {:?} failed: {}{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn json_string(output: &[u8], key: &str) -> String {
    let text = String::from_utf8(output.to_vec()).unwrap();
    let key = format!("\"{key}\"");
    let key_at = text.find(&key).unwrap_or_else(|| panic!("missing {key}"));
    let after_key = &text[key_at + key.len()..];
    let colon = after_key.find(':').expect("json field colon");
    let after_colon = after_key[colon + 1..].trim_start();
    let mut chars = after_colon.chars();
    assert_eq!(chars.next(), Some('"'), "json field is not a string");
    let mut out = String::new();
    let mut escaped = false;
    for ch in chars {
        if escaped {
            out.push(match ch {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            });
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return out;
        } else {
            out.push(ch);
        }
    }
    panic!("unterminated json string")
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

fn archive_objects_for_proof(work: &Path, proof_bytes: &[u8]) -> Vec<ArchiveObjectInput> {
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
            .join(".sor/objects/sha384")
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

pub(crate) fn produce_real_proof() -> ProducedProof {
    let dir = TestDir::new("producer");
    let work = dir.path().join("work");
    let keys = dir.path().join("device-keys");
    let sign_keys = dir.path().join("sign-keys");
    for path in [&work, &keys, &sign_keys] {
        fs::create_dir_all(path).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [&keys, &sign_keys] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    run_git(&work, &["init", "--quiet", "--template=", "-b", "main"]);
    run_git(&work, &["config", "user.name", "Ordinality Hosted Service"]);
    run_git(
        &work,
        &["config", "user.email", "hosted-service@ord.invalid"],
    );
    let init = ord_in(&work, &keys, &sign_keys, &["init", "--git"]);
    assert!(
        init.status.success(),
        "ord init --git failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(work.join("change.txt"), b"hosted lifecycle object\n").unwrap();
    let create = ord_in(&work, &keys, &sign_keys, &["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "ord proof create failed: {}{}",
        String::from_utf8_lossy(&create.stdout),
        String::from_utf8_lossy(&create.stderr)
    );
    let proof_relative = json_string(&create.stdout, "proof_path");
    let proof_bytes = fs::read(work.join(&proof_relative)).unwrap();
    let verify = ord_in(
        &work,
        &keys,
        &sign_keys,
        &["proof", "verify", &proof_relative, "--json"],
    );
    assert!(
        verify.status.success(),
        "ord proof verify failed: {}{}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
    let objects = archive_objects_for_proof(&work, &proof_bytes);
    let (trust_anchors, trust_keys) = load_repo_trust_anchors(&work);
    fs::write(
        work.join("change.txt"),
        b"hosted lifecycle replacement object\n",
    )
    .unwrap();
    let create_replacement = ord_in(&work, &keys, &sign_keys, &["proof", "create", "--json"]);
    assert!(
        create_replacement.status.success(),
        "ord proof create (replacement) failed: {}{}",
        String::from_utf8_lossy(&create_replacement.stdout),
        String::from_utf8_lossy(&create_replacement.stderr)
    );
    let replacement_relative = json_string(&create_replacement.stdout, "proof_path");
    let replacement_proof_bytes = fs::read(work.join(&replacement_relative)).unwrap();
    ProducedProof {
        proof_bytes,
        objects,
        trust_anchors,
        trust_keys,
        replacement_proof_bytes,
    }
}
