//! Process-boundary coverage for the portable M5 proof verifier.

use std::fs;
use std::path::{Path, PathBuf};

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

#[cfg(unix)]
#[test]
fn proof_show_rejects_fifo_and_symlink_without_hanging_and_accepts_regular_file() {
    use std::os::unix::fs::symlink;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = TestDir::new_on_disk("proof-show-regular-file");
    let regular = dir.path().join("positive.ocp");
    fs::write(&regular, POSITIVE_BUNDLE).unwrap();

    let ok = Command::new(binary())
        .args(["proof", "show"])
        .arg(&regular)
        .arg("--json")
        .output()
        .expect("run ord proof show on regular file");
    assert!(
        ok.status.success(),
        "ord proof show failed on regular file: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("\"diagnosticOnly\":true"));

    let run_show_with_timeout = |path: &Path| {
        let mut child = Command::new(binary())
            .args(["proof", "show"])
            .arg(path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ord proof show");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if child.try_wait().unwrap().is_some() {
                return child.wait_with_output().unwrap();
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("ord proof show hung on {}", path.display());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    let fifo = dir.path().join("proof.fifo");
    let mkfifo = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(mkfifo.success(), "mkfifo failed");
    let fifo_out = run_show_with_timeout(&fifo);
    assert_eq!(fifo_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&fifo_out.stderr).contains("expected a regular file"),
        "stderr: {}",
        String::from_utf8_lossy(&fifo_out.stderr)
    );

    let link = dir.path().join("proof-link.ocp");
    symlink(&regular, &link).unwrap();
    let link_out = run_show_with_timeout(&link);
    assert_eq!(link_out.status.code(), Some(1));
}
