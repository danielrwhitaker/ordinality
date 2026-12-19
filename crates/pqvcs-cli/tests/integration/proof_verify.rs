//! Process-boundary coverage for the portable M5 proof verifier.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_server_core::change_proof::{
    self, missing_dependencies, sha384, MissingDependency, RecordKind,
};
use pqvcs_server_core::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};

use crate::common::{binary, TestDir};

const POSITIVE_BUNDLE: &[u8] = include_bytes!("../fixtures/positive-agent-change.ocp");

fn snapshot(directory: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn collect(directory: &Path, files: &mut Vec<(PathBuf, Vec<u8>)>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect(&path, files);
            } else {
                files.push((path.clone(), fs::read(path).unwrap()));
            }
        }
    }
    let mut files = Vec::new();
    collect(directory, &mut files);
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files
}

#[test]
fn independent_verifier_accepts_copied_bundle_in_another_process_and_directory() {
    let producer = TestDir::new_on_disk("proof-producer");
    let producer_cwd = producer.path().join("producer");
    fs::create_dir(&producer_cwd).unwrap();
    let original = producer.path().join("positive.ocp");
    fs::write(&original, POSITIVE_BUNDLE).unwrap();

    // This process records the producer-side result, then exits before the
    // verifier subprocess is started. The accepted proof's result record and
    // the CLI projection are both checked against the second process output.
    let recorded = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&original)
        .arg("--json")
        .current_dir(&producer_cwd)
        .output()
        .expect("run producer-side proof evaluation");
    assert!(
        recorded.status.success(),
        "producer-side proof evaluation failed: {}",
        String::from_utf8_lossy(&recorded.stderr)
    );
    let recorded_result = String::from_utf8(recorded.stdout).unwrap();
    assert!(recorded_result.contains("\"accepted\":true"));
    assert!(recorded_result.contains("\"code\":\"OK\""));
    assert!(recorded_result.contains("pqvcs/proof-verify-result/v1"));

    let verifier_dir = producer.path().join("verifier-only");
    fs::create_dir(&verifier_dir).unwrap();
    let copied = verifier_dir.join("copied-proof.ocp");
    fs::copy(&original, &copied).unwrap();
    let producer_before = snapshot(producer.path());
    let verifier_before = snapshot(&verifier_dir);

    let verified = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&copied)
        .arg("--json")
        .current_dir(&verifier_dir)
        .output()
        .expect("run independent verifier process");
    assert!(
        verified.status.success(),
        "independent verifier failed: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert_eq!(verified.stdout, recorded_result.as_bytes());
    assert_eq!(snapshot(producer.path()), producer_before);
    assert_eq!(snapshot(&verifier_dir), verifier_before);
}

fn proof_path(output: &[u8]) -> String {
    let text = String::from_utf8(output.to_vec()).unwrap();
    let marker = "\"proof_path\":\"";
    let start = text.find(marker).unwrap() + marker.len();
    let end = text[start..].find('"').unwrap() + start;
    text[start..end].to_owned()
}

struct DecodedPublication {
    kind: Vec<u8>,
    target_ref: Vec<u8>,
    before_git_head: Vec<u8>,
    after_git_commit: Vec<u8>,
    git_tree: Vec<u8>,
    ordinal_head: Vec<u8>,
    mapping_record: Vec<u8>,
    receipt: Vec<u8>,
    reread: bool,
    status: Vec<u8>,
}

fn decode_publication(path: &Path) -> DecodedPublication {
    let bytes = fs::read(path).unwrap();
    let envelope = change_proof::decode(&bytes).unwrap();
    let publication = envelope.record(RecordKind::Publication).unwrap();
    let bytes = |id: u64| publication.bytes(id).unwrap().to_vec();
    DecodedPublication {
        kind: bytes(1),
        target_ref: bytes(2),
        before_git_head: bytes(3),
        after_git_commit: bytes(4),
        git_tree: bytes(5),
        ordinal_head: bytes(6),
        mapping_record: bytes(7),
        receipt: bytes(8),
        reread: publication.bool(9).unwrap(),
        status: bytes(10),
    }
}

fn create_colocated_proof(sor: &crate::common::Sor) -> String {
    let mut command = sor.command(["proof", "create", "--json"]);
    crate::git_common::isolate_git(&mut command, sor);
    let create = command.output().unwrap();
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    proof_path(&create.stdout)
}

fn verify_proof_output(sor: &crate::common::Sor, proof: &str) {
    let verified = sor.run(["proof", "verify", proof, "--json"]);
    assert!(
        verified.status.success(),
        "proof verify: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(String::from_utf8_lossy(&verified.stdout).contains("\"accepted\":true"));
}

fn assert_human_create_json(output: &[u8], git_present: bool) {
    let text = String::from_utf8(output.to_vec()).unwrap();
    for required in [
        "\"schema\":\"pqvcs/proof-create-result/v1\"",
        "\"accepted\":true",
        "\"code\":\"OK\"",
        "\"warrant_id\":null",
        "\"warrant_path\":null",
        "\"warrant\":{\"status\":\"verified\",\"present\":false,\"absence\":\"explicit_human_device\"}",
    ] {
        assert!(text.contains(required), "missing {required}: {text}");
    }
    let mapping = format!("\"git_mapping\":{{\"present\":{git_present}");
    assert!(text.contains(&mapping), "missing {mapping}: {text}");
}

fn copied_verify_matches(
    sor: &crate::common::Sor,
    relative_proof: &str,
    label: &str,
) -> (Vec<u8>, Vec<u8>) {
    let original_verify = sor.run(["proof", "verify", relative_proof, "--json"]);
    assert!(
        original_verify.status.success(),
        "{label} original verify: {}",
        String::from_utf8_lossy(&original_verify.stderr)
    );
    let outside = sor.dir().join(format!("{label}-verifier"));
    fs::create_dir(&outside).unwrap();
    let copied = outside.join("copied-proof.ocp");
    fs::copy(sor.work().join(relative_proof), &copied).unwrap();
    let copied_verify = sor
        .command_in(&outside, ["proof", "verify"])
        .arg(&copied)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        copied_verify.status.success(),
        "{label} copied verify: {}",
        String::from_utf8_lossy(&copied_verify.stderr)
    );
    assert_eq!(copied_verify.stdout, original_verify.stdout);
    (original_verify.stdout, copied_verify.stdout)
}

#[test]
fn human_proof_create_and_verify_work_in_a_standalone_repository() {
    let sor = crate::common::Sor::new("proof-human-standalone");
    let init = sor.run(["init", "--no-git"]);
    assert!(
        init.status.success(),
        "ord init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(sor.work().join("human.txt"), b"human proof\n").unwrap();
    let create = sor.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_human_create_json(&create.stdout, false);
    let proof = proof_path(&create.stdout);
    assert!(!sor.work().join(".sor/proofs/warrants").exists());
    let publication = decode_publication(&sor.work().join(&proof));
    assert_eq!(publication.kind, b"local-ordinal-status");
    assert!(publication.after_git_commit.is_empty());
    assert!(publication.git_tree.is_empty());
    assert!(!publication.receipt.is_empty());
    assert!(publication.reread);
    let (original, copied) = copied_verify_matches(&sor, &proof, "standalone");
    assert!(original.windows(15).any(|w| w == b"\"accepted\":true"));
    assert_eq!(original, copied);
}

#[test]
fn human_proof_create_and_verify_work_in_a_colocated_repository() {
    let sor = crate::common::Sor::new("proof-human-colocated");
    crate::git_common::init_git(&sor, "true");
    let mut init_command = sor.command(["init", "--git"]);
    crate::git_common::isolate_git(&mut init_command, &sor);
    let init = init_command.output().unwrap();
    assert!(
        init.status.success(),
        "ord init --git: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(sor.work().join("human.txt"), b"human proof\n").unwrap();
    let mut create_command = sor.command(["proof", "create", "--json"]);
    crate::git_common::isolate_git(&mut create_command, &sor);
    let create = create_command.output().unwrap();
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_human_create_json(&create.stdout, true);
    let proof = proof_path(&create.stdout);
    copied_verify_matches(&sor, &proof, "colocated");
}

#[test]
fn m7_git_publication_first_and_next_proofs_bind_actual_git_rereads() {
    let sor = crate::common::Sor::new("m7-git-publication-rereads");
    crate::git_common::init_git(&sor, "true");
    let mut init_command = sor.command(["init", "--git"]);
    crate::git_common::isolate_git(&mut init_command, &sor);
    let init = init_command.output().unwrap();
    assert!(
        init.status.success(),
        "ord init --git: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    fs::write(sor.work().join("human.txt"), b"first proof\n").unwrap();
    let first_proof = create_colocated_proof(&sor);
    verify_proof_output(&sor, &first_proof);
    let first = decode_publication(&sor.work().join(&first_proof));
    assert_eq!(first.kind, b"git-colocation");
    assert_eq!(first.target_ref, b"refs/heads/main");
    assert!(first.before_git_head.is_empty());
    assert_eq!(first.after_git_commit.len(), 20);
    assert_eq!(first.git_tree.len(), 20);
    assert_eq!(first.ordinal_head.len(), 48);
    assert_ne!(first.mapping_record, vec![0; 48]);
    assert_eq!(
        change_proof::sha384(&first.receipt).as_slice(),
        first.mapping_record.as_slice()
    );
    assert!(first.reread);
    assert_eq!(first.status, b"published");

    let first_head = crate::git_common::git(&sor, ["rev-parse", "--verify", "refs/heads/main"]);
    assert!(first_head.status.success(), "{first_head:?}");
    assert_eq!(
        String::from_utf8(first_head.stdout).unwrap().trim(),
        hex::encode(&first.after_git_commit)
    );
    let first_tree = crate::git_common::git(&sor, ["rev-parse", "refs/heads/main^{tree}"]);
    assert!(first_tree.status.success(), "{first_tree:?}");
    assert_eq!(
        String::from_utf8(first_tree.stdout).unwrap().trim(),
        hex::encode(&first.git_tree)
    );
    let first_mapping = sor.run(["git", "mapping"]);
    assert!(first_mapping.status.success(), "{first_mapping:?}");
    assert!(
        String::from_utf8_lossy(&first_mapping.stdout).contains(&format!(
            "{} sha384:{}\n",
            hex::encode(&first.after_git_commit),
            hex::encode(&first.ordinal_head)
        ))
    );

    fs::write(sor.work().join("human.txt"), b"first proof\nsecond proof\n").unwrap();
    let second_proof = create_colocated_proof(&sor);
    verify_proof_output(&sor, &second_proof);
    let second = decode_publication(&sor.work().join(&second_proof));
    assert_eq!(second.kind, b"git-colocation");
    assert_eq!(second.target_ref, b"refs/heads/main");
    assert_eq!(second.before_git_head, first.after_git_commit);
    assert_eq!(second.after_git_commit.len(), 20);
    assert_ne!(second.after_git_commit, first.after_git_commit);
    assert_eq!(second.git_tree.len(), 20);
    assert_ne!(second.ordinal_head, first.ordinal_head);
    assert_eq!(
        change_proof::sha384(&second.receipt).as_slice(),
        second.mapping_record.as_slice()
    );
    assert!(second.reread);
    assert_eq!(second.status, b"published");

    let second_head = crate::git_common::git(&sor, ["rev-parse", "--verify", "refs/heads/main"]);
    assert!(second_head.status.success(), "{second_head:?}");
    assert_eq!(
        String::from_utf8(second_head.stdout).unwrap().trim(),
        hex::encode(&second.after_git_commit)
    );
    let second_tree = crate::git_common::git(&sor, ["rev-parse", "refs/heads/main^{tree}"]);
    assert!(second_tree.status.success(), "{second_tree:?}");
    assert_eq!(
        String::from_utf8(second_tree.stdout).unwrap().trim(),
        hex::encode(&second.git_tree)
    );
    let second_mapping = sor.run(["git", "mapping"]);
    assert!(second_mapping.status.success(), "{second_mapping:?}");
    assert!(
        String::from_utf8_lossy(&second_mapping.stdout).contains(&format!(
            "{} sha384:{}\n",
            hex::encode(&second.after_git_commit),
            hex::encode(&second.ordinal_head)
        ))
    );
}

#[test]
fn human_proof_create_rejects_an_agent_warrant_before_mutation() {
    let sor = crate::common::Sor::new("proof-human-warrant-rejected");
    let init = sor.run(["init", "--no-git"]);
    assert!(init.status.success());
    fs::write(sor.work().join("human.txt"), b"human proof\n").unwrap();
    fs::write(sor.dir().join("supplied.acw"), b"not a warrant").unwrap();
    let before = snapshot(&sor.work());
    let create = sor
        .command(["proof", "create", "--json", "--warrant"])
        .arg(sor.dir().join("supplied.acw"))
        .output()
        .unwrap();
    assert!(!create.status.success());
    assert!(
        String::from_utf8_lossy(&create.stderr).contains("active agent run"),
        "stderr: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_eq!(snapshot(&sor.work()), before);
}

struct ObjectRootFixture {
    _sor: crate::common::Sor,
    proof_path: PathBuf,
    objects: Vec<([u8; 48], Vec<u8>)>,
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn create_object_root_fixture(label: &str) -> ObjectRootFixture {
    let sor = crate::common::Sor::new(label);
    let init = sor.run(["init", "--no-git"]);
    assert!(
        init.status.success(),
        "ord init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(sor.work().join("tracked.txt"), b"targeted object lookup\n").unwrap();
    let create = sor.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let relative_proof = proof_path(&create.stdout);
    let proof_path = sor.work().join(relative_proof);
    let proof_bytes = fs::read(&proof_path).unwrap();
    let mut source = SliceBundleBytes::new(&proof_bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();
    let required: BTreeSet<[u8; 48]> = missing_dependencies(&bundle.envelope, &BTreeSet::new())
        .into_iter()
        .filter_map(|item| match item {
            MissingDependency::Object { object_id, .. } => object_id.as_slice().try_into().ok(),
            _ => None,
        })
        .collect();
    assert!(
        !required.is_empty(),
        "generated proof must reference at least one external object"
    );

    let mut objects = Vec::with_capacity(required.len());
    for object_id in required {
        let hex = hex_bytes(&object_id);
        let store_path = sor
            .work()
            .join(".sor/objects/sha384")
            .join(&hex[..2])
            .join(&hex[2..]);
        let bytes = fs::read(&store_path).unwrap_or_else(|error| {
            panic!("read closure object {}: {error}", store_path.display())
        });
        assert_eq!(sha384(&bytes), object_id);
        objects.push((object_id, bytes));
    }

    ObjectRootFixture {
        _sor: sor,
        proof_path,
        objects,
    }
}

fn verify_with_object_roots(proof: &Path, roots: &[&Path]) -> std::process::Output {
    let mut cmd = std::process::Command::new(binary());
    cmd.args(["proof", "verify"]).arg(proof);
    for root in roots {
        cmd.arg("--object-root").arg(root);
    }
    cmd.arg("--json").output().expect("run ord proof verify")
}

#[test]
fn object_root_resolves_flat_and_sharded_layouts() {
    let fixture = create_object_root_fixture("proof-object-root-layouts");
    let dir = TestDir::new_on_disk("proof-object-root-layouts-store");

    let flat_root = dir.path().join("flat");
    let shard1_root = dir.path().join("shard1");
    let shard2_root = dir.path().join("shard2");
    fs::create_dir_all(&flat_root).unwrap();
    fs::create_dir_all(&shard1_root).unwrap();
    fs::create_dir_all(&shard2_root).unwrap();

    for (object_id, bytes) in &fixture.objects {
        let hex = hex_bytes(object_id);
        fs::write(flat_root.join(&hex), bytes).unwrap();

        let level1 = shard1_root.join(&hex[..2]);
        fs::create_dir_all(&level1).unwrap();
        fs::write(level1.join(&hex), bytes).unwrap();

        let level2 = shard2_root.join(&hex[..2]).join(&hex[2..4]);
        fs::create_dir_all(&level2).unwrap();
        fs::write(level2.join(&hex), bytes).unwrap();
    }

    for (label, root) in [
        ("flat", flat_root.as_path()),
        ("one-level shard", shard1_root.as_path()),
        ("two-level shard", shard2_root.as_path()),
    ] {
        let output = verify_with_object_roots(&fixture.proof_path, &[root]);
        assert!(
            output.status.success(),
            "{label} verify failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("\"accepted\":true"), "{label}: {stdout}");
    }
}

#[test]
fn object_root_resolves_nested_fallback_layout() {
    let fixture = create_object_root_fixture("proof-object-root-fallback");
    let dir = TestDir::new_on_disk("proof-object-root-fallback-store");
    let root = dir.path().join("objects");
    let nested = root.join("archive").join("deep");
    fs::create_dir_all(&nested).unwrap();

    for (index, (object_id, bytes)) in fixture.objects.iter().enumerate() {
        let hex = if index == 0 {
            hex_bytes(object_id).to_ascii_uppercase()
        } else {
            hex_bytes(object_id)
        };
        fs::write(nested.join(&hex), bytes).unwrap();
    }

    let output = verify_with_object_roots(&fixture.proof_path, &[&root]);
    assert!(
        output.status.success(),
        "nested fallback verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("\"accepted\":true"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn object_root_rejects_symlinks_to_valid_objects() {
    let fixture = create_object_root_fixture("proof-object-root-symlink");
    let dir = TestDir::new_on_disk("proof-object-root-symlink-store");
    let target_dir = dir.path().join("external");
    let flat_root = dir.path().join("flat-symlinks");
    let nested_root = dir.path().join("nested-symlinks");
    fs::create_dir_all(&target_dir).unwrap();
    fs::create_dir_all(&flat_root).unwrap();
    fs::create_dir_all(nested_root.join("deep")).unwrap();

    for (object_id, bytes) in &fixture.objects {
        let hex = hex_bytes(object_id);
        let real_path = target_dir.join(&hex);
        fs::write(&real_path, bytes).unwrap();
        std::os::unix::fs::symlink(&real_path, flat_root.join(&hex)).unwrap();
        std::os::unix::fs::symlink(&real_path, nested_root.join("deep").join(&hex)).unwrap();
    }

    for (label, root) in [
        ("flat symlink", flat_root.as_path()),
        ("nested symlink", nested_root.as_path()),
    ] {
        let output = verify_with_object_roots(&fixture.proof_path, &[root]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{label} should report incomplete: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.contains("\"code\":\"ERR_PCC_MISSING_OBJECT\""),
            "{label}: {stdout}"
        );
    }
}

#[test]
fn object_root_corrupted_digest_does_not_block_valid_second_root() {
    let fixture = create_object_root_fixture("proof-object-root-corrupted");
    let dir = TestDir::new_on_disk("proof-object-root-corrupted-store");
    let bad_root = dir.path().join("bad");
    let good_root = dir.path().join("good");
    fs::create_dir_all(&bad_root).unwrap();
    fs::create_dir_all(&good_root).unwrap();

    for (object_id, bytes) in &fixture.objects {
        let hex = hex_bytes(object_id);
        fs::write(bad_root.join(&hex), b"corrupted payload").unwrap();
        fs::write(good_root.join(&hex), bytes).unwrap();
    }

    let only_bad = verify_with_object_roots(&fixture.proof_path, &[&bad_root]);
    assert_eq!(only_bad.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&only_bad.stdout).contains("\"code\":\"ERR_PCC_MISSING_OBJECT\"")
    );

    let both = verify_with_object_roots(&fixture.proof_path, &[&bad_root, &good_root]);
    assert!(
        both.status.success(),
        "verify with fallback root failed: stdout={} stderr={}",
        String::from_utf8_lossy(&both.stdout),
        String::from_utf8_lossy(&both.stderr)
    );
    assert!(String::from_utf8_lossy(&both.stdout).contains("\"accepted\":true"));
}

#[test]
fn object_root_rejects_oversized_required_file() {
    let fixture = create_object_root_fixture("proof-object-root-oversized");
    let dir = TestDir::new_on_disk("proof-object-root-oversized-store");
    let root = dir.path().join("objects");
    fs::create_dir_all(&root).unwrap();

    for (index, (object_id, bytes)) in fixture.objects.iter().enumerate() {
        let hex = hex_bytes(object_id);
        let path = root.join(&hex);
        if index == 0 {
            let file = fs::File::create(&path).unwrap();
            file.set_len((256 << 20) + 1).unwrap();
        } else {
            fs::write(&path, bytes).unwrap();
        }
    }

    let output = verify_with_object_roots(&fixture.proof_path, &[&root]);
    assert_eq!(
        output.status.code(),
        Some(74),
        "oversized required file should fail with I/O error (EX_IOERR=74): stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("exceeds per-file limit"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn object_root_ignores_many_unrelated_objects() {
    let fixture = create_object_root_fixture("proof-object-root-unrelated");
    let dir = TestDir::new_on_disk("proof-object-root-unrelated-store");
    let root = dir.path().join("objects");
    fs::create_dir_all(&root).unwrap();

    for (object_id, bytes) in &fixture.objects {
        let hex = hex_bytes(object_id);
        fs::write(root.join(&hex), bytes).unwrap();
    }

    // Add many unrelated 96-hex-character files, plus an oversized unrelated
    // 96-hex-character file that a full directory scan would fail to read.
    for index in 0u32..500 {
        let unrelated_id = sha384(&index.to_le_bytes());
        let hex = hex_bytes(&unrelated_id);
        fs::write(root.join(&hex), b"unrelated object").unwrap();
    }
    let oversized_unrelated = root.join(hex_bytes(&sha384(b"oversized-unrelated")));
    fs::File::create(&oversized_unrelated)
        .unwrap()
        .set_len((256 << 20) + 1)
        .unwrap();

    let output = verify_with_object_roots(&fixture.proof_path, &[&root]);
    assert!(
        output.status.success(),
        "verify with unrelated objects failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("\"accepted\":true"));
}
