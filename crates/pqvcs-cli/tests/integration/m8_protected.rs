//! M8-2.2 protected CLI proof composition and replay evidence.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use crate::m8_evidence::{self, BuildOptions, SubstituteOptions};
use aws_lc_rs::digest;
use pqvcs_cli_test_support::{binary, OrdHarness, TestDir};
use pqvcs_wire_proofs::change_proof::{self, PccValue, RecordKind};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf()
}

fn run_evidence_helper(
    root: &Path,
    v1_proof: &Path,
    git_evidence: &Path,
    output: &Path,
    self_contained: bool,
) {
    let mut command = Command::new("python3");
    command
        .arg(root.join("docs/m7/protected_journey_evidence.py"))
        .arg("--v1-proof")
        .arg(v1_proof)
        .arg("--git-evidence")
        .arg(git_evidence)
        .arg("--output-dir")
        .arg(output)
        .arg("--epoch")
        .arg("0")
        .arg("--tree-size")
        .arg("1");
    if self_contained {
        command.arg("--self-contained");
    } else {
        command
            .arg("--object-source")
            .arg(v1_proof.parent().unwrap().join("store-objects"));
    }
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "evidence helper: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn compose_with_ord(
    v1_proof: &Path,
    artifact: &Path,
    signer_anchors: &Path,
    output: &Path,
    external: bool,
) -> Output {
    compose_with_ord_anchors(
        v1_proof,
        artifact,
        signer_anchors,
        output,
        external,
        Some(&artifact.join("trust-anchors.bin")),
    )
}

fn compose_with_ord_anchors(
    v1_proof: &Path,
    artifact: &Path,
    signer_anchors: &Path,
    output: &Path,
    external: bool,
    witness_anchors: Option<&Path>,
) -> Output {
    let mut command = Command::new(binary());
    command
        .args(["proof", "protect"])
        .arg(v1_proof)
        .arg("--descriptor")
        .arg(artifact.join("descriptor.bin"))
        .arg("--reconciliation")
        .arg(artifact.join("reconciliation.bin"))
        .arg("--evaluation-time")
        .arg("150")
        .arg("--trust-anchors")
        .arg(signer_anchors)
        .arg("--output")
        .arg(output);
    if let Some(anchors) = witness_anchors {
        command.arg("--witness-trust-anchors").arg(anchors);
    }
    if external {
        command.arg("--object-root").arg(artifact.join("objects"));
    }
    command.output().unwrap()
}

fn verify_proof(
    proof: &Path,
    objects: Option<&Path>,
    signer_anchors: &Path,
    witness_anchors: Option<&Path>,
) -> Output {
    let mut command = Command::new(binary());
    command
        .args(["proof", "verify"])
        .arg(proof)
        .arg("--trust-anchors")
        .arg(signer_anchors);
    if let Some(objects) = objects {
        command.arg("--object-root").arg(objects);
    }
    if let Some(anchors) = witness_anchors {
        command.arg("--witness-trust-anchors").arg(anchors);
    }
    command
        .arg("--evaluation-time")
        .arg("150")
        .arg("--json")
        .output()
        .unwrap()
}

fn tree_snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            entries.push((
                path.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read(path).unwrap(),
            ));
        }
    }
    entries.sort();
    entries
}

fn write_replay_export(
    dir: &Path,
    name: &str,
    proof: &Path,
    object_source: Option<&Path>,
    signer_anchors: &Path,
    trust_anchors: &Path,
) -> PathBuf {
    let export = dir.join(name);
    fs::create_dir(&export).unwrap();
    fs::copy(proof, export.join("change.ocp")).unwrap();
    copy_dir(signer_anchors, &export.join("signers"));
    fs::copy(trust_anchors, export.join("trust-anchors.bin")).unwrap();
    if let Some(object_source) = object_source {
        let objects = export.join("objects");
        fs::create_dir(&objects).unwrap();
        let envelope = change_proof::decode(&fs::read(proof).unwrap()).unwrap();
        for object_id in change_proof::object_closure_roots(&envelope) {
            let object_hex = hex::encode(object_id);
            fs::copy(object_source.join(&object_hex), objects.join(&object_hex)).unwrap();
        }
    }
    fs::write(export.join("replay.json"), "{\"evaluationTimeMs\":150}\n").unwrap();
    export
}

#[cfg(unix)]
fn pinned_ord_binary() -> (&'static Path, &'static str) {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    static SHIM: OnceLock<(TestDir, PathBuf, String)> = OnceLock::new();
    let (_, path, pin) = SHIM.get_or_init(|| {
        let dir = TestDir::new_executable("m8-replay-ord-shim");
        let shim_path = dir.path().join("ord");
        let ord = binary();
        let ord = std::path::absolute(&ord).unwrap_or(ord);
        let mut script = Vec::from(&b"#!/bin/sh\nexec '"[..]);
        for &byte in ord.as_os_str().as_bytes() {
            if byte == b'\'' {
                script.extend_from_slice(b"'\\''");
            } else {
                script.push(byte);
            }
        }
        script.extend_from_slice(b"' \"$@\"\n");
        fs::write(&shim_path, &script).unwrap();
        fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755)).unwrap();
        let ord_digest = digest::digest(&digest::SHA384, &script);
        let pin = format!("sha384:{}", hex::encode(ord_digest.as_ref()));
        (dir, shim_path, pin)
    });
    (path.as_path(), pin.as_str())
}

#[cfg(not(unix))]
fn pinned_ord_binary() -> (&'static Path, &'static str) {
    static ORD_SHA384_PIN: OnceLock<(PathBuf, String)> = OnceLock::new();
    let (path, pin) = ORD_SHA384_PIN.get_or_init(|| {
        let ord = binary();
        let ord_bytes = fs::read(&ord).unwrap();
        let ord_digest = digest::digest(&digest::SHA384, &ord_bytes);
        let pin = format!("sha384:{}", hex::encode(ord_digest.as_ref()));
        (ord, pin)
    });
    (path.as_path(), pin.as_str())
}

fn run_replay_runner(root: &Path, exports: &[PathBuf]) -> Output {
    let (ord, ord_pin) = pinned_ord_binary();
    let mut command = Command::new("python3");
    command
        .arg(root.join("scripts/m8_replay.py"))
        .arg("--ord-binary")
        .arg(ord)
        .arg("--ord-sha384")
        .arg(ord_pin);
    for export in exports {
        command.arg("--export").arg(export);
    }
    command.output().unwrap()
}

struct PreparedV1Case {
    v1: PathBuf,
    git_evidence: PathBuf,
    store_objects: PathBuf,
    trust_anchors: PathBuf,
    case_dir: PathBuf,
}

fn prepare_v1_case(dir: &TestDir, name: &str, evidence: &[u8]) -> PreparedV1Case {
    let case = dir.path().join(name);
    fs::create_dir_all(&case).unwrap();
    let ord = pqvcs_cli_test_support::git::colocated_repo(name);
    fs::write(ord.work().join("human.txt"), evidence).unwrap();
    let mut create = ord.command(["proof", "create", "--json"]);
    pqvcs_cli_test_support::git::isolate_git(&mut create, &ord);
    let create = create.output().unwrap();
    assert!(
        create.status.success(),
        "{}",
        String::from_utf8_lossy(&create.stderr)
    );
    let text = String::from_utf8(create.stdout).unwrap();
    let marker = "\"proof_path\":\"";
    let start = text.find(marker).unwrap() + marker.len();
    let end = text[start..].find('"').unwrap() + start;
    let proof = ord.work().join(&text[start..end]);
    let v1 = case.join("source.ocp");
    fs::copy(&proof, &v1).unwrap();
    let envelope = change_proof::decode(&fs::read(&proof).unwrap()).unwrap();
    let receipt = envelope
        .record(RecordKind::Publication)
        .unwrap()
        .bytes(8)
        .unwrap();
    let git_evidence = case.join("git-evidence.bin");
    fs::write(&git_evidence, receipt).unwrap();
    let store_objects = case.join("store-objects");
    hardlink_dir(&ord.work().join(".ord/objects/sha384"), &store_objects);
    let trust_anchors = case.join("trust-anchors");
    copy_dir(&ord.work().join(".ord/signers"), &trust_anchors);
    PreparedV1Case {
        v1,
        git_evidence,
        store_objects,
        trust_anchors,
        case_dir: case,
    }
}

fn prepare_signer_anchors(dir: &TestDir, name: &str) -> PathBuf {
    let case = dir.path().join(name);
    fs::create_dir_all(&case).unwrap();
    let ord = OrdHarness::new(name);
    assert!(ord.command(["init"]).output().unwrap().status.success());
    let trust_anchors = case.join("trust-anchors");
    copy_dir(&ord.work().join(".ord/signers"), &trust_anchors);
    trust_anchors
}

fn prepare_case_python(
    dir: &TestDir,
    name: &str,
    self_contained: bool,
    evidence: &[u8],
) -> (PathBuf, PathBuf, PathBuf) {
    let root = workspace_root();
    let prepared = prepare_v1_case(dir, name, evidence);
    let artifact = prepared.case_dir.join("artifact");
    run_evidence_helper(
        &root,
        &prepared.v1,
        &prepared.git_evidence,
        &artifact,
        self_contained,
    );
    (prepared.v1, artifact, prepared.trust_anchors)
}

fn prepare_case_native(
    dir: &TestDir,
    name: &str,
    self_contained: bool,
    evidence: &[u8],
) -> (PathBuf, PathBuf, PathBuf) {
    let prepared = prepare_v1_case(dir, name, evidence);
    let artifact = prepared.case_dir.join("artifact");
    m8_evidence::build_evidence(&BuildOptions {
        v1_proof: &prepared.v1,
        git_evidence: &prepared.git_evidence,
        object_source: (!self_contained).then_some(prepared.store_objects.as_path()),
        output_dir: &artifact,
        epoch: 0,
        tree_size: 1,
        evaluation_time: 150,
        self_contained,
        cut_sizes: &[],
        prior_receipts: &[],
    });
    (prepared.v1, artifact, prepared.trust_anchors)
}

fn copy_dir(source: &Path, target: &Path) {
    fs::create_dir(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap().path();
        let destination = target.join(entry.file_name().unwrap());
        if entry.is_dir() {
            copy_dir(&entry, &destination);
        } else {
            fs::copy(&entry, &destination).unwrap();
        }
    }
}

fn hardlink_dir(source: &Path, target: &Path) {
    fs::create_dir(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap().path();
        let destination = target.join(entry.file_name().unwrap());
        if entry.is_dir() {
            hardlink_dir(&entry, &destination);
        } else if fs::hard_link(&entry, &destination).is_err() {
            fs::copy(&entry, &destination).unwrap();
        }
    }
}

#[test]
fn m8_protected_compose_and_replay_both_closure_encodings() {
    let dir = TestDir::new("m8-protected-closures");

    // Keep one Python evidence-helper invocation end-to-end to preserve
    // cross-implementation wire compatibility with Rust.
    let (v1, external_artifact, external_signer_anchors) =
        prepare_case_python(&dir, "external", false, b"m8 external git evidence");
    let external_proof = dir.path().join("protected-external.ocp");
    let compose = compose_with_ord(
        &v1,
        &external_artifact,
        &external_signer_anchors,
        &external_proof,
        true,
    );
    assert!(
        compose.status.success(),
        "compose external stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compose.stdout),
        String::from_utf8_lossy(&compose.stderr)
    );
    let replay_dir = dir.path().join("external-replay");
    fs::create_dir(&replay_dir).unwrap();
    let replay_proof = replay_dir.join("proof.ocp");
    let replay_objects = replay_dir.join("objects");
    fs::copy(&external_proof, &replay_proof).unwrap();
    fs::create_dir(&replay_objects).unwrap();
    for entry in fs::read_dir(external_artifact.join("objects")).unwrap() {
        let entry = entry.unwrap().path();
        fs::copy(&entry, replay_objects.join(entry.file_name().unwrap())).unwrap();
    }
    let before = tree_snapshot(&replay_dir);
    let external_anchors = external_artifact.join("trust-anchors.bin");
    let first = verify_proof(
        &replay_proof,
        Some(&replay_objects),
        &external_signer_anchors,
        Some(&external_anchors),
    );
    assert!(
        first.status.success(),
        "external verify stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let second = verify_proof(
        &replay_proof,
        Some(&replay_objects),
        &external_signer_anchors,
        Some(&external_anchors),
    );
    assert!(second.status.success());
    assert_eq!(first.stdout, second.stdout);
    let first_stdout = String::from_utf8_lossy(&first.stdout);
    assert!(first_stdout.contains("\"accepted\":true"), "{first_stdout}");
    assert!(
        first_stdout.contains("\"witness_quorum\":\"verified\""),
        "protected v2 proof must report verified witness_quorum: {first_stdout}"
    );
    assert_eq!(tree_snapshot(&replay_dir), before);

    let (inline_v1, inline_artifact, inline_signer_anchors) =
        prepare_case_native(&dir, "inline", true, b"m8 inline git evidence");
    let inline_proof = dir.path().join("protected-inline.ocp");
    let compose = compose_with_ord(
        &inline_v1,
        &inline_artifact,
        &inline_signer_anchors,
        &inline_proof,
        false,
    );
    assert!(
        compose.status.success(),
        "compose inline stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compose.stdout),
        String::from_utf8_lossy(&compose.stderr)
    );
    let inline_anchors = inline_artifact.join("trust-anchors.bin");
    let first = verify_proof(
        &inline_proof,
        None,
        &inline_signer_anchors,
        Some(&inline_anchors),
    );
    assert!(
        first.status.success(),
        "inline verify stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let second = verify_proof(
        &inline_proof,
        None,
        &inline_signer_anchors,
        Some(&inline_anchors),
    );
    assert!(second.status.success());
    assert_eq!(first.stdout, second.stdout);

    let exports = vec![
        write_replay_export(
            dir.path(),
            "external-export",
            &external_proof,
            Some(&external_artifact.join("objects")),
            &external_signer_anchors,
            &external_anchors,
        ),
        write_replay_export(
            dir.path(),
            "inline-export",
            &inline_proof,
            None,
            &inline_signer_anchors,
            &inline_anchors,
        ),
    ];
    let replay = run_replay_runner(&workspace_root(), &exports);
    assert!(
        replay.status.success(),
        "m8 replay stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr)
    );
    let replay_stdout = String::from_utf8_lossy(&replay.stdout);
    for needle in [
        "\"status\":\"passed\"",
        "\"self-contained-command\"",
        "\"object-root-command\"",
        "\"missing-dependency\"",
        "\"altered-inventory-entry\"",
        "synthetic local compatibility evidence only",
    ] {
        assert!(
            replay_stdout.contains(needle),
            "missing {needle}: {replay_stdout}"
        );
    }
}

#[test]
fn m8_protected_missing_dependency_and_exact_witness_mismatch() {
    let dir = TestDir::new("m8-protected-negatives");
    let (v1, base, base_signer_anchors) =
        prepare_case_native(&dir, "base", false, b"base witness evidence");
    let base_witness_anchors = base.join("trust-anchors.bin");
    let protected = dir.path().join("protected.ocp");
    let compose = compose_with_ord(&v1, &base, &base_signer_anchors, &protected, true);
    assert!(compose.status.success(), "{compose:?}");

    // Without witness trust anchors, both `ord proof protect` and `ord proof verify` must fail closed.
    let no_anchor_out = dir.path().join("no-anchor.ocp");
    let no_anchor_compose =
        compose_with_ord_anchors(&v1, &base, &base_signer_anchors, &no_anchor_out, true, None);
    assert!(
        !no_anchor_compose.status.success(),
        "protect without trust anchors must fail closed: {no_anchor_compose:?}"
    );
    assert!(!no_anchor_out.exists());

    let no_anchor_verify = verify_proof(
        &protected,
        Some(&base.join("objects")),
        &base_signer_anchors,
        None,
    );
    assert_eq!(
        no_anchor_verify.status.code(),
        Some(1),
        "{no_anchor_verify:?}"
    );
    assert!(no_anchor_verify.stdout.is_empty(), "{no_anchor_verify:?}");
    let no_anchor_text = String::from_utf8_lossy(&no_anchor_verify.stderr);
    assert!(
        no_anchor_text.contains("\"code\":\"ERR_PCC_WITNESS_MISMATCH\""),
        "{no_anchor_text}"
    );
    assert!(!no_anchor_text.contains("\"accepted\":true"));

    let missing_dir = dir.path().join("missing-objects");
    fs::create_dir(&missing_dir).unwrap();
    for entry in fs::read_dir(base.join("objects")).unwrap() {
        let entry = entry.unwrap().path();
        fs::copy(&entry, missing_dir.join(entry.file_name().unwrap())).unwrap();
    }
    let metadata = fs::read_to_string(base.join("metadata.json")).unwrap();
    let key = "\"receiptDigest\": \"";
    let start = metadata.find(key).unwrap() + key.len();
    let receipt = metadata[start..start + 96].to_owned();
    fs::remove_file(missing_dir.join(receipt)).unwrap();
    let missing = verify_proof(
        &protected,
        Some(&missing_dir),
        &base_signer_anchors,
        Some(&base_witness_anchors),
    );
    assert_eq!(missing.status.code(), Some(3), "{missing:?}");
    assert!(missing.stdout.is_empty(), "{missing:?}");
    assert!(String::from_utf8_lossy(&missing.stderr).contains("\"status\":\"incomplete\""));

    let (_, donor, _) = prepare_case_native(&dir, "donor", false, b"donor witness evidence");
    let donor1 = dir.path().join("donor1");
    let donor_git_evidence = dir.path().join("donor/git-evidence.bin");
    let donor_store_objects = dir.path().join("donor/store-objects");
    let prior_receipt = donor.join("receipt.bin");
    m8_evidence::build_evidence(&BuildOptions {
        v1_proof: &v1,
        git_evidence: &donor_git_evidence,
        object_source: Some(&donor_store_objects),
        output_dir: &donor1,
        epoch: 1,
        tree_size: 2,
        evaluation_time: 150,
        self_contained: false,
        cut_sizes: &[1],
        prior_receipts: &[prior_receipt.as_path()],
    });
    let donor = donor1;
    let substituted = dir.path().join("substituted");
    m8_evidence::build_substituted(&SubstituteOptions {
        v1_proof: &v1,
        base_descriptor: &base.join("descriptor.bin"),
        base_reconciliation: &base.join("reconciliation.bin"),
        donor_request: &donor.join("request.bin"),
        donor_receipt: &donor.join("receipt.bin"),
        source_objects: &base.join("objects"),
        output_dir: &substituted,
        evaluation_time: 150,
    });
    let mismatch = verify_proof(
        &substituted.join("proof.ocp"),
        Some(&substituted.join("objects")),
        &base_signer_anchors,
        Some(&substituted.join("trust-anchors.bin")),
    );
    assert_eq!(mismatch.status.code(), Some(1), "{mismatch:?}");
    assert!(mismatch.stdout.is_empty(), "{mismatch:?}");
    let text = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        text.contains("\"code\":\"ERR_PCC_WITNESS_MISMATCH\""),
        "{text}"
    );
}

#[test]
fn m8_protected_refuses_forged_signatures_and_missing_trust_anchors() {
    let dir = TestDir::new("m8-protected-crypto-refusals");
    let (v1, artifact, trust_anchors) =
        prepare_case_native(&dir, "forged", true, b"m8 forged signature test");
    let unrelated_anchors = prepare_signer_anchors(&dir, "other");

    // 1. Missing --trust-anchors / --repo must fail closed and not create output.
    let no_anchors_out = dir.path().join("no-anchors.ocp");
    let missing_anchors = Command::new(binary())
        .args(["proof", "protect"])
        .arg(&v1)
        .arg("--descriptor")
        .arg(artifact.join("descriptor.bin"))
        .arg("--reconciliation")
        .arg(artifact.join("reconciliation.bin"))
        .arg("--witness-trust-anchors")
        .arg(artifact.join("trust-anchors.bin"))
        .arg("--evaluation-time")
        .arg("150")
        .arg("--output")
        .arg(&no_anchors_out)
        .output()
        .unwrap();
    assert!(!missing_anchors.status.success());
    assert!(!no_anchors_out.exists());

    // 2. Empty trust-anchors directory must fail closed and not create output.
    let empty_anchors = dir.path().join("empty-anchors");
    fs::create_dir(&empty_anchors).unwrap();
    let empty_out = dir.path().join("empty-anchors.ocp");
    let empty_res = compose_with_ord(&v1, &artifact, &empty_anchors, &empty_out, false);
    assert!(!empty_res.status.success());
    assert!(!empty_out.exists());

    // 3. Unrelated trust anchors must refuse the signature and not create output.
    let wrong_out = dir.path().join("wrong-anchors.ocp");
    let wrong_res = compose_with_ord(&v1, &artifact, &unrelated_anchors, &wrong_out, false);
    assert!(!wrong_res.status.success());
    assert!(
        String::from_utf8_lossy(&wrong_res.stderr).contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
        "stderr: {}",
        String::from_utf8_lossy(&wrong_res.stderr)
    );
    assert!(!wrong_out.exists());

    // 4. Forged v1 proof with zeroed Authorization.signature.bytes (record kind 6, field 12)
    //    and recomputed structural digests must be refused and write no output file.
    let mut envelope = change_proof::decode(&fs::read(&v1).unwrap()).unwrap();
    {
        let auth = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Authorization)
            .unwrap();
        let sig = auth.fields.iter_mut().find(|field| field.id == 12).unwrap();
        let len = match &sig.value {
            PccValue::Bytes(bytes) => bytes.len(),
            other => panic!("expected bytes signature, got {other:?}"),
        };
        assert!(len > 0);
        sig.value = PccValue::Bytes(vec![0u8; len]);
    }
    let digests = change_proof::recompute_proof_digests(&envelope, None).unwrap();
    {
        let auth = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Authorization)
            .unwrap();
        auth.fields
            .iter_mut()
            .find(|field| field.id == 16)
            .unwrap()
            .value = PccValue::Bytes(digests.authorization.to_vec());
    }
    {
        let result = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Result)
            .unwrap();
        result
            .fields
            .iter_mut()
            .find(|field| field.id == 10)
            .unwrap()
            .value = PccValue::Bytes(digests.authorization.to_vec());
    }
    let forged_bytes = change_proof::encode(&envelope).unwrap();
    let mut envelope = change_proof::decode(&forged_bytes).unwrap();
    let env_digest = change_proof::projected_envelope_digest(&envelope).unwrap();
    {
        let result = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Result)
            .unwrap();
        result
            .fields
            .iter_mut()
            .find(|field| field.id == 6)
            .unwrap()
            .value = PccValue::Bytes(env_digest.to_vec());
    }
    let forged_v1 = dir.path().join("forged-v1.ocp");
    fs::write(&forged_v1, change_proof::encode(&envelope).unwrap()).unwrap();

    let forged_out = dir.path().join("forged-protected-v2.ocp");
    let forged_res = compose_with_ord(&forged_v1, &artifact, &trust_anchors, &forged_out, false);
    assert!(!forged_res.status.success());
    let stderr = String::from_utf8_lossy(&forged_res.stderr);
    assert!(
        stderr.contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
        "expected signature refusal in stderr, got: {stderr}"
    );
    assert!(
        !forged_out.exists(),
        "forged proof must not create output file"
    );
}

#[test]
fn proof_protect_exits_zero_on_broken_pipe() {
    let dir = TestDir::new("m8-protect-broken-pipe");
    let (v1, artifact, trust_anchors) =
        prepare_case_native(&dir, "pipe", true, b"pipe-protected\n");
    let out_path = dir.path().join("protected-pipe.ocp");

    let mut child = Command::new(binary())
        .args(["proof", "protect"])
        .arg(&v1)
        .arg("--descriptor")
        .arg(artifact.join("descriptor.bin"))
        .arg("--reconciliation")
        .arg(artifact.join("reconciliation.bin"))
        .arg("--evaluation-time")
        .arg("150")
        .arg("--trust-anchors")
        .arg(&trust_anchors)
        .arg("--witness-trust-anchors")
        .arg(artifact.join("trust-anchors.bin"))
        .arg("-o")
        .arg(&out_path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected clean exit on BrokenPipe for proof protect, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("panic"),
        "unexpected panic on BrokenPipe: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out_path.exists(), "protected proof should still be written");
}
