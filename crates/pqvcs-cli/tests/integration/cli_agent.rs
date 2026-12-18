//! `ord agent` integration tests (Requirement 13).
//!
//! The repositories are built through the library in the same shape the
//! commands write, and the child records its operation with the real `ord
//! save` through the agent environment. The outer command under test is
//! always the real `ord` binary.

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pqvcs_cli::keys::{current_signer, Signer, AGENT_KEY_VAR, AGENT_RUN_VAR};
use pqvcs_cli::ops::{record, IndexedOp, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{
    default_composite_algorithm, KeyPair, Profile, SecretKey, Signature, SECRET_KEY_TEXT_PREFIX,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{
    compute_use_key, op_type, sign_warrant, ActionType, AgentChangeWarrant, DelegationRecord,
    LocalOperationRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use crate::common::{binary, git as git_test, Sor};

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

fn sor_with_private_key_dir(name: &str) -> Sor {
    let sor = Sor::new(name);
    set_mode(&sor.key_dir(), 0o700);
    sor
}

/// Builds a repository in `ord`'s working directory. Its init Operation is
/// signed by the same Device_Key the CLI will load from `PQVCS_KEY_DIR`, as a
/// real `ord init` leaves it.
fn init_repository(sor: &Sor) {
    let keys = KeyStore::file(sor.key_dir());
    let (secret, _) = keys
        .load_or_create(
            device_entry_name(default_composite_algorithm()),
            Profile::Default,
        )
        .unwrap();
    let device = secret.key_pair().unwrap();
    let repo = Repo::init(&sor.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &Signer::Device(device),
        op_type::INIT,
        &view,
        &[rev],
        None,
    )
    .unwrap();
}

/// Every Operation as indexed.
fn indexed_ops(work: &Path) -> Vec<IndexedOp> {
    let repo = Repo::open(work, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    idx.ops().to_vec()
}

/// Every Local_Operation_Record in the Operation_Log.
fn operation_records(work: &Path) -> Vec<LocalOperationRecord> {
    // Polling must not recover a partially appended frame while the agent
    // holds the write lock. Read a stable snapshot without changing the log.
    let repo = Repo::open(work, LockMode::Read).unwrap();
    let (log, _) = OpLogFile::open_read_only(repo.dir().join("oplog")).unwrap();
    log.records()
        .iter()
        .map(|stored| {
            stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap()
        })
        .collect()
}

#[test]
fn reading_operation_records_leaves_an_incomplete_tail_untouched() {
    let sor = sor_with_private_key_dir("agent-log-read");
    init_repository(&sor);
    let work = sor.work();
    let path = work.join(".sor/oplog");
    {
        let _repo = Repo::open(&work, LockMode::Write).unwrap();
        let mut log = fs::OpenOptions::new().append(true).open(&path).unwrap();
        log.write_all(&[0, 0]).unwrap();
        log.sync_all().unwrap();
    }
    let before = fs::read(&path).unwrap();
    let records = operation_records(&work);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].operation_type, op_type::INIT);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(!fs::read_dir(work.join(".sor")).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("oplog.discarded-")));
}

/// The Delegation stored for `run_hex`, and its Entry_ID.
fn read_delegation(work: &Path, run_hex: &str) -> (DelegationRecord, Vec<u8>) {
    let path = work.join(".sor/runs").join(run_hex).join("delegation");
    let bytes = fs::read(path).unwrap();
    let stored = StoredRecord::decode(&bytes).unwrap();
    let signed = stored.to_signed::<DelegationRecord>().unwrap();
    let id = signed.entry_id(HashAlgorithm::Sha384);
    (signed.decode_record().unwrap(), id)
}

/// A command running `ord agent` with this test binary as the child. The
/// child runs only `backend_agent::child_helper`, normally ignored so it never
/// runs by itself in the outer test suite.
fn agent_command(sor: &Sor, mode: &str) -> Command {
    let helper = std::env::current_exe().unwrap();
    let mut args: Vec<OsString> = ["agent", "--name", "tester", "--hours", "1", "--"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(helper.into_os_string());
    for arg in [
        "backend_agent::child_helper",
        "--exact",
        "--ignored",
        "--nocapture",
    ] {
        args.push(OsString::from(arg));
    }
    let mut command = sor.command(args);
    command
        .env("ORD_AGENT_CHILD_MODE", mode)
        .env("ORD_AGENT_CHILD_WORK", sor.work())
        .env("ORD_AGENT_CHILD_SCAN", sor.dir());
    command
}

/// Whether any regular file under `path` contains `needle`.
fn tree_contains(path: &Path, needle: &[u8]) -> bool {
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return false;
        };
        if meta.is_dir() {
            tree_contains(&path, needle)
        } else if meta.is_file() {
            fs::read(&path)
                .map(|bytes| {
                    needle.is_empty() || bytes.windows(needle.len()).any(|window| window == needle)
                })
                .unwrap_or(false)
        } else {
            false
        }
    })
}

/// Whether `bytes` contains `needle`.
fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || bytes.windows(needle.len()).any(|window| window == needle)
}

/// The child work expected of an agent: write a file and record it through
/// the agent environment. It also scans the whole test directory for the
/// secret key's hex while the key is still in its own environment, without
/// printing or storing that hex.
fn work_child(work: &Path) {
    let key_text = std::env::var(AGENT_KEY_VAR).unwrap();
    let run_hex = std::env::var(AGENT_RUN_VAR).unwrap();
    assert!(key_text.starts_with(SECRET_KEY_TEXT_PREFIX));
    assert_eq!(run_hex.len(), 32);
    let agent_pair = SecretKey::from_text(&key_text).unwrap().key_pair().unwrap();
    let (delegation, _) = read_delegation(work, &run_hex);
    assert_eq!(agent_pair.key_id(), delegation.agent_public_key.key_id());
    assert_eq!(hex::encode(&delegation.agent_run), run_hex);

    // The environment selects this run's Agent_Key. Check that directly
    // before dropping the read lock so a real `ord save` can take the write
    // lock for itself.
    {
        let repo = Repo::open(work, LockMode::Read).unwrap();
        let store = KeyStore::device_default().unwrap();
        let signer = current_signer(&repo, &store, SystemClock.now()).unwrap();
        match &signer {
            Signer::Agent { key, .. } => assert_eq!(key.key_id(), agent_pair.key_id()),
            other => panic!("expected the agent signer, got {other:?}"),
        }
    }

    fs::write(work.join("agent-file.txt"), b"agent work\n").unwrap();
    let save = Command::new(binary())
        .args(["save", "-m", "child"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        save.status.success(),
        "ord save failed: {}",
        String::from_utf8_lossy(&save.stderr)
    );

    let scan = PathBuf::from(std::env::var("ORD_AGENT_CHILD_SCAN").unwrap());
    let hexpart = key_text.strip_prefix(SECRET_KEY_TEXT_PREFIX).unwrap();
    assert!(
        !tree_contains(&scan, hexpart.as_bytes()),
        "the agent key's hex was written below {}",
        scan.display()
    );
}

/// Waits for `path` to appear, at most ten seconds.
fn wait_for_file(path: &Path) {
    let started = Instant::now();
    while !path.exists() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "timed out waiting for {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A child that can be killed mid-run. It first waits for its write marker,
/// then writes one file and waits for its release marker.
fn sleeping_child() {
    let write_marker = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WRITE").unwrap());
    let release = PathBuf::from(std::env::var("ORD_AGENT_CHILD_RELEASE").unwrap());
    wait_for_file(&write_marker);
    let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
    fs::write(work.join("dead-file.txt"), b"dead run work\n").unwrap();
    wait_for_file(&release);
}

/// Digest the names and contents of every regular file below `root`.
fn tree_digest(root: &Path) -> String {
    fn collect(root: &Path, directory: &Path, rows: &mut Vec<String>) {
        if !directory.exists() {
            return;
        }
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                collect(root, &path, rows);
            } else if meta.is_file() {
                let bytes = if meta.len() == 0 {
                    Vec::new()
                } else {
                    fs::read(&path).unwrap()
                };
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                rows.push(format!(
                    "{relative}:{}",
                    hex::encode(HashAlgorithm::Sha384.digest(&bytes))
                ));
            }
        }
    }
    if !root.exists() {
        return "absent".to_owned();
    }
    let mut rows = Vec::new();
    collect(root, root, &mut rows);
    rows.sort();
    hex::encode(HashAlgorithm::Sha384.digest(rows.join("\n").as_bytes()))
}

fn git_probe(work: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(work)
        .output()
        .unwrap();
    if out.status.success() {
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    } else {
        format!("exit:{}", out.status.code().unwrap_or(-1))
    }
}

/// The durable and Git publication state the out-of-scope attempt must leave untouched.
fn mutation_oracle(work: &Path) -> String {
    let op_types = operation_records(work)
        .iter()
        .map(|record| record.operation_type.to_string())
        .collect::<Vec<_>>()
        .join(",");
    [
        format!("sor={}", tree_digest(&work.join(".sor"))),
        format!("ops={op_types}"),
        format!(
            "head={}",
            git_probe(work, &["rev-parse", "--verify", "HEAD"])
        ),
        format!(
            "refs={}",
            git_probe(work, &["for-each-ref", "--format=%(refname) %(objectname)"])
        ),
        format!(
            "commits={}",
            git_probe(work, &["rev-list", "--count", "--all"])
        ),
    ]
    .join("\n")
}

fn json_string_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Positive then negative proof creation inside one live agent run. The
/// human delegator explicitly issues a warrant for the allowed path before the
/// positive attempt; the negative attempt reuses that warrant as the demo
/// contract's scope oracle and must leave every durable and Git publication
/// byte untouched.
fn proof_scope_child(work: &Path) {
    let demo = work.join("demo");
    fs::create_dir_all(&demo).unwrap();
    fs::write(demo.join("allowed.txt"), b"accepted proof scope change\n").unwrap();
    let fault_dir = PathBuf::from(std::env::var("ORD_AGENT_CHILD_SCAN").unwrap());
    let run_hex = std::env::var(AGENT_RUN_VAR).unwrap();
    let issued_warrant = fault_dir.join("issued-positive.acw");
    let issue = Command::new(binary())
        .args(["proof", "warrant", "--run", &run_hex, "--output"])
        .arg(&issued_warrant)
        .current_dir(work)
        .env_remove(AGENT_RUN_VAR)
        .env_remove(AGENT_KEY_VAR)
        .output()
        .unwrap();
    assert!(
        issue.status.success(),
        "human warrant issuance failed: {}{}",
        String::from_utf8_lossy(&issue.stdout),
        String::from_utf8_lossy(&issue.stderr)
    );
    let positive = Command::new(binary())
        .args(["proof", "create", "--json", "--warrant"])
        .arg(&issued_warrant)
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        positive.status.success(),
        "positive proof create failed: {}{}",
        String::from_utf8_lossy(&positive.stdout),
        String::from_utf8_lossy(&positive.stderr)
    );
    let positive_json = String::from_utf8(positive.stdout).unwrap();
    let warrant = json_string_field(&positive_json, "warrant_path")
        .expect("positive proof output carries warrant_path")
        .to_owned();
    assert!(work.join(&warrant).is_file());
    let proof = json_string_field(&positive_json, "proof_path")
        .expect("positive proof output carries proof_path")
        .to_owned();
    let verified = Command::new(binary())
        .args(["proof", "verify", &proof, "--json"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "fresh-process proof verification failed: {}{}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );

    let before = mutation_oracle(work);
    fs::write(demo.join("out-of-scope.txt"), b"first refused path\n").unwrap();
    fs::write(demo.join("zz-scope.txt"), b"second refused path\n").unwrap();
    let negative = Command::new(binary())
        .args(["proof", "create", "--json", "--warrant", &warrant])
        .current_dir(work)
        // When the binary has fault injection, reaching even the first Git
        // export fault point would prove the refusal happened too late.
        .env("ORD_TEST_FAULT", "index-done")
        .env("ORD_TEST_FAULT_DIR", &fault_dir)
        .output()
        .unwrap();
    let _ = fs::remove_file(demo.join("out-of-scope.txt"));
    let _ = fs::remove_file(demo.join("zz-scope.txt"));
    assert!(
        !negative.status.success(),
        "out-of-scope proof create unexpectedly succeeded"
    );
    let refusal = String::from_utf8(negative.stdout).unwrap();
    for needle in [
        "\"schema\":\"pqvcs/proof-refusal/v1\"",
        "\"accepted\":false",
        "\"code\":\"ERR_ACW_SCOPE\"",
        "\"field\":\"warrant.paths\"",
        "\"path\":\"demo/out-of-scope.txt\"",
        "\"rule\":\"canonical-path-coverage\"",
        "\"expected_scope\":[\"demo/allowed.txt\"]",
        "reissue the agent change warrant with demo/out-of-scope.txt",
        "\"repository\":{\"status\":\"verified\"",
        "\"proposal\":{\"status\":\"verified\"",
        "\"policy\":{\"status\":\"verified\"",
        "\"warrant\":{\"status\":\"refused\"",
        "\"authorization\":{\"status\":\"not_checked\"",
        "\"integration\":{\"status\":\"not_checked\"",
        "\"durability\":{\"status\":\"not_checked\"",
        "\"publication\":{\"status\":\"not_checked\"",
    ] {
        assert!(refusal.contains(needle), "missing {needle}: {refusal}");
    }
    assert!(!refusal.contains("\"proof_path\""), "{refusal}");
    assert!(!refusal.contains("\"proof_digest\""), "{refusal}");
    assert_eq!(mutation_oracle(work), before);
    assert!(!fault_dir.join("index-done.reached").exists());
}

fn proof_missing_warrant_child(work: &Path) {
    let scan_dir = PathBuf::from(std::env::var("ORD_AGENT_CHILD_SCAN").unwrap());
    let empty_key_dir = scan_dir.join("empty-key-dir");
    fs::create_dir_all(&empty_key_dir).unwrap();
    set_mode(&empty_key_dir, 0o700);
    let proof_out = scan_dir.join("should-not-exist.ocp");
    let before = mutation_oracle(work);

    fs::write(work.join("marker.txt"), b"agent-change\n").unwrap();
    let out = Command::new(binary())
        .args(["proof", "create", "--json", "--output"])
        .arg(&proof_out)
        .current_dir(work)
        .env("PQVCS_KEY_DIR", &empty_key_dir)
        .output()
        .unwrap();
    let _ = fs::remove_file(work.join("marker.txt"));

    assert!(
        !out.status.success(),
        "agent proof create without --warrant unexpectedly succeeded: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains("Created device key"),
        "must not mint a substitute device key: {combined}"
    );
    assert!(
        combined.contains("--warrant"),
        "error should direct caller to supply --warrant: {combined}"
    );
    assert_eq!(fs::read_dir(&empty_key_dir).unwrap().count(), 0);
    assert!(!proof_out.exists());
    assert!(!work.join(".sor/proofs").exists());
    assert_eq!(mutation_oracle(work), before);
}

fn proof_wrong_delegator_child(work: &Path) {
    let scan_dir = PathBuf::from(std::env::var("ORD_AGENT_CHILD_SCAN").unwrap());
    let run_hex = std::env::var(AGENT_RUN_VAR).unwrap();
    let run = hex::decode(&run_hex).unwrap();
    let (delegation, delegation_id) = read_delegation(work, &run_hex);
    let before = mutation_oracle(work);

    fs::write(work.join("forged.txt"), b"forged delegator change\n").unwrap();
    let substitute = KeyPair::generate(Profile::Default).unwrap();
    let nonce = ChangeId::random().unwrap().0.to_vec();
    let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
    let now = SystemClock.now();
    let repo_id = {
        let repo = Repo::open(work, LockMode::Read).unwrap();
        repo.config().repository.to_vec()
    };
    let dummy_id = ObjectId::from_digest(HashAlgorithm::Sha384, &[1u8; 48]).unwrap();
    let record = AgentChangeWarrant {
        warrant_id: warrant_id.clone(),
        nonce,
        repository: repo_id.clone(),
        branch_or_target: b"local".to_vec(),
        run,
        delegation: delegation_id,
        agent_key: delegation.agent_public_key.key_id(),
        delegator_key: substitute.key_id(),
        action: ActionType::Land,
        paths: vec![b"forged.txt".to_vec()],
        previous_revision: dummy_id.clone(),
        previous_tree: dummy_id.clone(),
        proposal: dummy_id.clone(),
        policy_digest: dummy_id.clone(),
        policy_epoch: 0,
        not_before: now,
        expiry: delegation.expiry.min(now.saturating_add(300_000)),
        maximum_one_use_window: 300_000,
        use_key: compute_use_key(HashAlgorithm::Sha384, &repo_id, &warrant_id, &dummy_id).unwrap(),
    };
    let signed = sign_warrant(&record, &substitute, Profile::Default).unwrap();
    let forged_path = scan_dir.join("forged-delegator.acw");
    fs::write(
        &forged_path,
        StoredRecord::from_signed(&signed).encode().unwrap(),
    )
    .unwrap();

    let out = Command::new(binary())
        .args(["proof", "create", "--json", "--warrant"])
        .arg(&forged_path)
        .current_dir(work)
        .output()
        .unwrap();
    let _ = fs::remove_file(work.join("forged.txt"));

    assert!(
        !out.status.success(),
        "warrant signed by substitute delegator unexpectedly succeeded"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ERR_ACW_KEY_MISMATCH") || stderr.contains("delegatorKeyId"),
        "expected key mismatch error, got: {stderr}"
    );
    assert!(!work.join(".sor/proofs").exists());
    assert_eq!(mutation_oracle(work), before);
}

fn proof_tampered_signature_child(work: &Path) {
    let scan_dir = PathBuf::from(std::env::var("ORD_AGENT_CHILD_SCAN").unwrap());
    let run_hex = std::env::var(AGENT_RUN_VAR).unwrap();
    let before = mutation_oracle(work);

    fs::write(work.join("tampered.txt"), b"tampered signature change\n").unwrap();
    let valid_path = scan_dir.join("valid-before-tamper.acw");
    let issue = Command::new(binary())
        .args(["proof", "warrant", "--run", &run_hex, "--output"])
        .arg(&valid_path)
        .current_dir(work)
        .env_remove(AGENT_RUN_VAR)
        .env_remove(AGENT_KEY_VAR)
        .output()
        .unwrap();
    assert!(
        issue.status.success(),
        "human warrant issuance failed: {}{}",
        String::from_utf8_lossy(&issue.stdout),
        String::from_utf8_lossy(&issue.stderr)
    );

    let bytes = fs::read(&valid_path).unwrap();
    let mut signed = StoredRecord::decode(&bytes)
        .unwrap()
        .to_signed::<AgentChangeWarrant>()
        .unwrap();
    let mut sig_bytes = signed.signature.bytes().to_vec();
    sig_bytes[0] ^= 0xff;
    signed.signature = Signature::new(signed.signature.alg(), sig_bytes);
    let tampered_path = scan_dir.join("tampered.acw");
    fs::write(
        &tampered_path,
        StoredRecord::from_signed(&signed).encode().unwrap(),
    )
    .unwrap();

    let out = Command::new(binary())
        .args(["proof", "create", "--json", "--warrant"])
        .arg(&tampered_path)
        .current_dir(work)
        .output()
        .unwrap();
    let _ = fs::remove_file(work.join("tampered.txt"));

    assert!(
        !out.status.success(),
        "warrant with tampered signature unexpectedly succeeded"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ERR_ACW_SIGNATURE_INVALID") || stderr.contains("warrant.signature"),
        "expected signature invalid error, got: {stderr}"
    );
    assert!(!work.join(".sor/proofs").exists());
    assert_eq!(mutation_oracle(work), before);
}

/// The agent command's child. It is ignored in the outer run; `ord agent`
/// invokes it through this test binary with `--ignored`.
#[test]
#[ignore]
fn child_helper() {
    let Ok(mode) = std::env::var("ORD_AGENT_CHILD_MODE") else {
        return;
    };
    match mode.as_str() {
        "work" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            work_child(&work);
        }
        "sleep" => sleeping_child(),
        "idle" => {}
        "proof-scope" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            proof_scope_child(&work);
        }
        "proof-missing-warrant" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            proof_missing_warrant_child(&work);
        }
        "proof-wrong-delegator" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            proof_wrong_delegator_child(&work);
        }
        "proof-tampered-signature" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            proof_tampered_signature_child(&work);
        }
        other => panic!("unknown child mode {other}"),
    }
    if let Ok(code) = std::env::var("ORD_AGENT_CHILD_EXIT") {
        std::process::exit(code.parse().unwrap());
    }
}

#[test]
fn agent_child_operations_are_agent_signed_and_the_delegation_is_stored() {
    let sor = sor_with_private_key_dir("agent-run");
    init_repository(&sor);
    let out = agent_command(&sor, "work").output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let work = sor.work();
    let ops = indexed_ops(&work);
    assert_eq!(ops[0].op_type, op_type::INIT);
    assert_eq!(ops[1].op_type, op_type::RUN_START);
    assert_eq!(ops.last().unwrap().op_type, op_type::RUN_END);
    let start = &ops[1];
    let run = start.run.clone().unwrap();
    let middle = &ops[2..ops.len() - 1];
    assert!(!middle.is_empty());
    for op in middle.iter().chain(ops.last()) {
        assert_eq!(op.run, Some(run.clone()));
        assert_eq!(op.signer, start.signer);
    }
    assert!(middle.iter().any(|op| !op.created.is_empty()));
    assert_eq!(middle.len(), 2);
    assert_eq!(middle.first().unwrap().op_type, op_type::SNAPSHOT);
    assert_eq!(middle.last().unwrap().op_type, op_type::SAVE);
    assert!(work
        .join(".sor/signers")
        .join(hex::encode(start.signer.as_bytes()))
        .is_file());

    let run_hex = hex::encode(&run);
    assert!(work
        .join(".sor/runs")
        .join(&run_hex)
        .join("active")
        .is_file());
    let (delegation, delegation_id) = read_delegation(&work, &run_hex);
    assert_eq!(delegation.workload, b"local:tester");
    assert_eq!(delegation.agent_run, run);
    assert_eq!(delegation.expiry - delegation.not_before, 3_600_000);
    assert_eq!(delegation.scopes.len(), 1);
    assert_eq!(delegation.scopes[0].patterns, vec![b"**".to_vec()]);
    assert_eq!(delegation.scopes[0].actions, vec![ActionType::Land]);
    let repo = Repo::open(&work, LockMode::Read).unwrap();
    assert_eq!(delegation.scopes[0].repository, repo.config().repository);
    drop(repo);

    let records = operation_records(&work);
    for (position, record) in records.iter().enumerate().skip(1) {
        assert_eq!(
            record.delegation.as_deref(),
            Some(delegation_id.as_slice()),
            "operation {position}"
        );
        assert_eq!(record.agent_run.as_deref(), Some(run.as_slice()));
        assert!(delegation.not_before <= record.client_time);
        assert!(record.client_time < delegation.expiry);
    }
    let output = [out.stdout, out.stderr].concat();
    assert!(!contains(&output, SECRET_KEY_TEXT_PREFIX.as_bytes()));
}

#[test]
fn agent_exit_status_is_the_childs_and_the_end_is_recorded() {
    let sor = sor_with_private_key_dir("agent-exit");
    init_repository(&sor);
    let mut command = agent_command(&sor, "work");
    command.env("ORD_AGENT_CHILD_EXIT", "7");
    let out = command.output().unwrap();
    assert_eq!(out.status.code(), Some(7));
    let types: Vec<u64> = indexed_ops(&sor.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
}

/// Waits until `condition` holds, at most ten seconds.
fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_live_run_is_left_alone_and_a_dead_run_is_closed_device_signed() {
    let sor = sor_with_private_key_dir("agent-dead");
    init_repository(&sor);
    let write_marker = sor.dir().join("child-write");
    let release = sor.dir().join("child-release");
    let mut first_command = agent_command(&sor, "sleep");
    first_command
        .env("ORD_AGENT_CHILD_WRITE", &write_marker)
        .env("ORD_AGENT_CHILD_RELEASE", &release);
    first_command.stdout(Stdio::null()).stderr(Stdio::null());
    let mut first = first_command.spawn().unwrap();
    let work = sor.work();
    wait_until("the first run start", || {
        operation_records(&work)
            .iter()
            .any(|op| op.operation_type == op_type::RUN_START)
    });

    // While the wrapper holds `active`, another writing command leaves the
    // run alone.
    let second = agent_command(&sor, "idle").output().unwrap();
    assert_eq!(
        second.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(!indexed_ops(&work)
        .iter()
        .any(|op| op.op_type == op_type::RUN_CLOSED));

    // The child writes only after that live-run check, then the wrapper dies
    // before it can record the end Operation.
    fs::write(&write_marker, b"write\n").unwrap();
    wait_for_file(&work.join("dead-file.txt"));
    first.kill().unwrap();
    first.wait().unwrap();

    fs::write(&release, b"release\n").unwrap();
    let third = sor.run(vec!["status"]);
    assert_eq!(
        third.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&third.stderr)
    );
    let ops = indexed_ops(&work);
    let starts: Vec<&IndexedOp> = ops
        .iter()
        .filter(|op| op.op_type == op_type::RUN_START)
        .collect();
    assert_eq!(starts.len(), 2);
    let closed: Vec<&IndexedOp> = ops
        .iter()
        .filter(|op| op.op_type == op_type::RUN_CLOSED)
        .collect();
    assert_eq!(closed.len(), 1);
    let closed = closed[0];
    assert_eq!(closed.second_input, Some(starts[0].op_id.clone()));
    assert!(
        closed.run.is_none(),
        "a run closed Operation is Device-signed"
    );
    assert_eq!(closed.created.len(), 1, "the dead child's file is recorded");
}

#[test]
fn agent_proof_create_out_of_scope_refuses_before_mutation() {
    let sor = sor_with_private_key_dir("agent-proof-acw-scope");
    git_test::init_git(&sor, "false");
    let init = git_test::sor_command(&sor, &["init"]).output().unwrap();
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut command = agent_command(&sor, "proof-scope");
    git_test::isolate_git(&mut command, &sor);
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}
stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let types: Vec<u64> = indexed_ops(&sor.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
    assert!(types.contains(&op_type::SAVE));
}

#[test]
fn agent_proof_create_without_warrant_refuses_before_mutation_and_creates_no_device_key() {
    let sor = sor_with_private_key_dir("agent-proof-missing-warrant");
    git_test::init_git(&sor, "false");
    let init = git_test::sor_command(&sor, &["init"]).output().unwrap();
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut command = agent_command(&sor, "proof-missing-warrant");
    git_test::isolate_git(&mut command, &sor);
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let types: Vec<u64> = indexed_ops(&sor.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
    assert!(!types.contains(&op_type::SAVE));
}

#[test]
fn agent_proof_create_rejects_mismatched_delegator_warrant_before_mutation() {
    let sor = sor_with_private_key_dir("agent-proof-wrong-delegator");
    git_test::init_git(&sor, "false");
    let init = git_test::sor_command(&sor, &["init"]).output().unwrap();
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut command = agent_command(&sor, "proof-wrong-delegator");
    git_test::isolate_git(&mut command, &sor);
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let types: Vec<u64> = indexed_ops(&sor.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
    assert!(!types.contains(&op_type::SAVE));
}

#[test]
fn agent_proof_create_rejects_tampered_warrant_signature_before_mutation() {
    let sor = sor_with_private_key_dir("agent-proof-tampered-sig");
    git_test::init_git(&sor, "false");
    let init = git_test::sor_command(&sor, &["init"]).output().unwrap();
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut command = agent_command(&sor, "proof-tampered-signature");
    git_test::isolate_git(&mut command, &sor);
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let types: Vec<u64> = indexed_ops(&sor.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
    assert!(!types.contains(&op_type::SAVE));
}

#[test]
fn nested_agent_is_refused_before_touching_the_repository() {
    let sor = sor_with_private_key_dir("agent-nested");
    let mut command = sor.command(vec![
        "agent", "--name", "tester", "--hours", "1", "--", "cmd",
    ]);
    command
        .env(AGENT_RUN_VAR, "00000000000000000000000000000000")
        .env(AGENT_KEY_VAR, "not-a-real-key");
    let out = command.output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("ord agent cannot start inside an agent run"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn empty_agent_placeholders_allow_a_new_run() {
    let sor = sor_with_private_key_dir("agent-empty-placeholders");
    init_repository(&sor);
    let out = agent_command(&sor, "idle")
        .env(AGENT_RUN_VAR, "")
        .env(AGENT_KEY_VAR, "")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn hours_zero_and_over_one_week_are_refused_before_anything_is_written() {
    let sor = sor_with_private_key_dir("agent-hours");
    for hours in ["0", "169"] {
        let out = sor.run(vec![
            "agent".to_string(),
            "--hours".to_string(),
            hours.to_string(),
            "--".to_string(),
            "definitely-not-a-program".to_string(),
        ]);
        assert_eq!(out.status.code(), Some(1), "hours {hours}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--hours"),
            "hours {hours}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(fs::read_dir(sor.key_dir()).unwrap().count(), 0);
}
