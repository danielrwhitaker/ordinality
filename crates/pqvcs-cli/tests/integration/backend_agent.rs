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
use pqvcs_cli::wc::state::WcState;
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

use pqvcs_cli_test_support::{binary, git as git_test, OrdHarness};

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

pub(crate) fn ord_with_private_key_dir(name: &str) -> OrdHarness {
    let ord = OrdHarness::new(name);
    set_mode(&ord.key_dir(), 0o700);
    ord
}

/// Builds a repository in `ord`'s working directory. Its init Operation is
/// signed by the same Device_Key the CLI will load from `PQVCS_KEY_DIR`, as a
/// real `ord init` leaves it.
pub(crate) fn init_repository(ord: &OrdHarness) {
    let keys = KeyStore::file(ord.key_dir());
    let (secret, _) = keys
        .load_or_create(
            device_entry_name(default_composite_algorithm()),
            Profile::Default,
        )
        .unwrap();
    let device = secret.key_pair().unwrap();
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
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
pub(crate) fn indexed_ops(work: &Path) -> Vec<IndexedOp> {
    let repo = Repo::open(work, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().to_vec()
}

/// Every Local_Operation_Record in the Operation_Log.
pub(crate) fn operation_records(work: &Path) -> Vec<LocalOperationRecord> {
    // Polling must not recover a partially appended frame while the agent
    // holds the write lock. Read a stable snapshot without changing the log.
    let repo = Repo::open(work, LockMode::Read).unwrap();
    let (log, _) = OpLogFile::open_read_only(repo.dir().join("oplog")).unwrap();
    log.read_all()
        .unwrap()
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
    let ord = ord_with_private_key_dir("agent-log-read");
    init_repository(&ord);
    let work = ord.work();
    let path = work.join(".ord/oplog");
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
    assert!(!fs::read_dir(work.join(".ord")).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("oplog.discarded-")));
}

/// The Delegation stored for `run_hex`, and its Entry_ID.
fn read_delegation(work: &Path, run_hex: &str) -> (DelegationRecord, Vec<u8>) {
    let path = work.join(".ord/runs").join(run_hex).join("delegation");
    let bytes = fs::read(path).unwrap();
    let stored = StoredRecord::decode(&bytes).unwrap();
    let signed = stored.to_signed::<DelegationRecord>().unwrap();
    let id = signed.entry_id(HashAlgorithm::Sha384);
    (signed.decode_record().unwrap(), id)
}

/// A command running `ord agent` with this test binary as the child. The
/// child runs only `backend_agent::child_helper`, normally ignored so it never
/// runs by itself in the outer test suite.
fn agent_command(ord: &OrdHarness, mode: &str) -> Command {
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
    let mut command = ord.command(args);
    command
        .env("ORD_AGENT_CHILD_MODE", mode)
        .env("ORD_AGENT_CHILD_WORK", ord.work())
        .env("ORD_AGENT_CHILD_SCAN", ord.dir());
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
        format!("ord={}", tree_digest(&work.join(".ord"))),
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
        .unwrap()
        .to_owned();
    assert!(work.join(&warrant).is_file());
    let proof = json_string_field(&positive_json, "proof_path")
        .unwrap()
        .to_owned();
    let env =
        pqvcs_wire_proofs::change_proof::decode(&fs::read(work.join(&proof)).unwrap()).unwrap();
    let eval_time = env
        .record(pqvcs_wire_proofs::change_proof::RecordKind::Warrant)
        .unwrap()
        .uint(pqvcs_wire_proofs::change_proof::W_NOT_BEFORE)
        .unwrap()
        .to_string();
    let verified = Command::new(binary())
        .args(["proof", "verify", &proof, "--repo", "."])
        .args(["--evaluation-time", &eval_time, "--json"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(verified.status.success(), "{:?}", verified.stderr);

    let before = mutation_oracle(work);
    fs::write(demo.join("out-of-scope.txt"), b"first refused path\n").unwrap();
    fs::write(demo.join("zz-scope.txt"), b"second refused path\n").unwrap();
    let negative = Command::new(binary())
        .args(["proof", "create", "--json", "--warrant", &warrant])
        .current_dir(work)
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
    assert!(
        negative.stdout.is_empty(),
        "expected empty stdout for JSON refusal, got: {}",
        String::from_utf8_lossy(&negative.stdout)
    );
    let refusal = String::from_utf8(negative.stderr).unwrap();
    for needle in [
        "\"schema\":\"ordinality.cli.v1\"",
        "\"ok\":false",
        "\"kind\":\"proof_refused\"",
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

    // Human mode prints readable refusal details and next action instead of JSON.
    fs::write(demo.join("out-of-scope.txt"), b"first refused path\n").unwrap();
    let human_negative = Command::new(binary())
        .args(["proof", "create", "--warrant", &warrant])
        .current_dir(work)
        .env("ORD_TEST_FAULT", "index-done")
        .env("ORD_TEST_FAULT_DIR", &fault_dir)
        .output()
        .unwrap();
    let _ = fs::remove_file(demo.join("out-of-scope.txt"));
    assert_eq!(human_negative.status.code(), Some(1));
    let human_refusal = String::from_utf8(human_negative.stdout).unwrap();
    assert!(
        !human_refusal.trim_start().starts_with('{'),
        "human mode printed raw JSON: {human_refusal}"
    );
    for needle in [
        "proof refused: ERR_ACW_SCOPE at warrant.paths",
        "demo/out-of-scope.txt",
        "expected scope: demo/allowed.txt",
        "next action: reissue the agent change warrant with demo/out-of-scope.txt",
    ] {
        assert!(
            human_refusal.contains(needle),
            "missing {needle}: {human_refusal}"
        );
    }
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
    let active_run = std::env::var("ORD_AGENT_RUN").unwrap();
    let expected_hint = format!(
        "ord proof warrant --run {} --output <path>",
        &active_run[..8]
    );
    assert!(
        combined.contains(&expected_hint),
        "error should include runnable warrant command `{expected_hint}`: {combined}"
    );
    assert_eq!(fs::read_dir(&empty_key_dir).unwrap().count(), 0);
    assert!(!proof_out.exists());
    assert!(!work.join(".ord/proofs").exists());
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
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.is_empty(),
        "expected empty stdout on JSON refusal, got stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("\"schema\":\"ordinality.cli.v1\"")
            && stderr.contains("\"ok\":false")
            && stderr.contains("\"kind\":\"proof_refused\"")
            && (stderr.contains("\"code\":\"ERR_ACW_KEY_MISMATCH\"")
                || stderr.contains("delegatorKeyId")),
        "expected key mismatch refusal envelope on stderr, got stdout={stdout} stderr={stderr}"
    );
    assert!(!work.join(".ord/proofs").exists());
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
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.is_empty(),
        "expected empty stdout on JSON refusal, got stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("\"schema\":\"ordinality.cli.v1\"")
            && stderr.contains("\"ok\":false")
            && stderr.contains("\"kind\":\"proof_refused\"")
            && (stderr.contains("\"code\":\"ERR_ACW_SIGNATURE_INVALID\"")
                || stderr.contains("warrant.signature")),
        "expected signature invalid refusal envelope on stderr, got stdout={stdout} stderr={stderr}"
    );
    assert!(!work.join(".ord/proofs").exists());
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
        "save-reuse" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            save_reuse_child(&work);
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
        "scope-docs-only" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            scope_docs_only_child(&work);
        }
        "scope-deny-save-and-exit" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            scope_deny_save_and_exit_child(&work);
        }
        "proof-warrant-torn-tail" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            proof_warrant_torn_tail_child(&work);
        }
        "signal-edit-and-wait" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            signal_edit_and_wait_child(&work);
        }
        other => panic!("unknown child mode {other}"),
    }
    if let Ok(code) = std::env::var("ORD_AGENT_CHILD_EXIT") {
        std::process::exit(code.parse().unwrap());
    }
}

#[test]
fn agent_child_operations_are_agent_signed_and_the_delegation_is_stored() {
    let ord = ord_with_private_key_dir("agent-run");
    init_repository(&ord);
    let out = agent_command(&ord, "work").output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let work = ord.work();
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
    assert_eq!(middle.len(), 1);
    assert_eq!(middle[0].op_type, op_type::SAVE);
    assert!(work
        .join(".ord/signers")
        .join(hex::encode(start.signer.as_bytes()))
        .is_file());

    let run_hex = hex::encode(&run);
    assert!(work
        .join(".ord/runs")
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
    let ord = ord_with_private_key_dir("agent-exit");
    init_repository(&ord);
    let mut command = agent_command(&ord, "work");
    command.env("ORD_AGENT_CHILD_EXIT", "7");
    let out = command.output().unwrap();
    assert_eq!(out.status.code(), Some(7));
    let types: Vec<u64> = indexed_ops(&ord.work())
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
    let ord = ord_with_private_key_dir("agent-dead");
    init_repository(&ord);
    let write_marker = ord.dir().join("child-write");
    let release = ord.dir().join("child-release");
    let mut first_command = agent_command(&ord, "sleep");
    first_command
        .env("ORD_AGENT_CHILD_WRITE", &write_marker)
        .env("ORD_AGENT_CHILD_RELEASE", &release);
    first_command.stdout(Stdio::null()).stderr(Stdio::null());
    let mut first = first_command.spawn().unwrap();
    let work = ord.work();
    wait_until("the first run start", || {
        operation_records(&work)
            .iter()
            .any(|op| op.operation_type == op_type::RUN_START)
    });

    // While the wrapper holds `active`, another writing command leaves the
    // run alone.
    let second = agent_command(&ord, "idle").output().unwrap();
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
    let third = ord.run(vec!["status"]);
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
    let ord = ord_with_private_key_dir("agent-proof-acw-scope");
    git_test::init_git(&ord, "false");
    let init = git_test::ord_command(&ord, &["init"]).output().unwrap();
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut command = agent_command(&ord, "proof-scope");
    git_test::isolate_git(&mut command, &ord);
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}
stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let types: Vec<u64> = indexed_ops(&ord.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
    assert!(types.contains(&op_type::SAVE));
}

#[test]
fn agent_proof_create_without_warrant_refuses_before_mutation_and_creates_no_device_key() {
    let ord = ord_with_private_key_dir("agent-proof-missing-warrant");
    git_test::init_git(&ord, "false");
    let init = git_test::ord_command(&ord, &["init"]).output().unwrap();
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut command = agent_command(&ord, "proof-missing-warrant");
    git_test::isolate_git(&mut command, &ord);
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let types: Vec<u64> = indexed_ops(&ord.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
    assert!(!types.contains(&op_type::SAVE));
}

#[test]
fn agent_proof_create_rejects_mismatched_delegator_warrant_before_mutation() {
    let ord = ord_with_private_key_dir("agent-proof-wrong-delegator");
    git_test::init_git(&ord, "false");
    let init = git_test::ord_command(&ord, &["init"]).output().unwrap();
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut command = agent_command(&ord, "proof-wrong-delegator");
    git_test::isolate_git(&mut command, &ord);
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let types: Vec<u64> = indexed_ops(&ord.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
    assert!(!types.contains(&op_type::SAVE));
}

#[test]
fn agent_proof_create_rejects_tampered_warrant_signature_before_mutation() {
    let ord = ord_with_private_key_dir("agent-proof-tampered-sig");
    git_test::init_git(&ord, "false");
    let init = git_test::ord_command(&ord, &["init"]).output().unwrap();
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut command = agent_command(&ord, "proof-tampered-signature");
    git_test::isolate_git(&mut command, &ord);
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let types: Vec<u64> = indexed_ops(&ord.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
    assert!(!types.contains(&op_type::SAVE));
}

#[test]
fn nested_agent_is_refused_before_touching_the_repository() {
    let ord = ord_with_private_key_dir("agent-nested");
    let mut command = ord.command(vec![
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
    let ord = ord_with_private_key_dir("agent-empty-placeholders");
    init_repository(&ord);
    let out = agent_command(&ord, "idle")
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
    let ord = ord_with_private_key_dir("agent-hours");
    for hours in ["0", "169"] {
        let out = ord.run(vec![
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
    assert_eq!(fs::read_dir(ord.key_dir()).unwrap().count(), 0);
}

fn save_reuse_child(work: &Path) {
    // 1. Make a colocated Git commit before running `ord save`, without any
    //    intervening `ord` command. `prepare_before_snapshot` must import it
    //    before `capture_working_copy` runs.
    fs::write(work.join("git-before-agent.txt"), b"from git\n").unwrap();
    let add = Command::new("git")
        .args(["add", "git-before-agent.txt"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "git add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let commit = Command::new("git")
        .args(["commit", "-m", "commit before agent save"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        commit.status.success(),
        "git commit failed: {}",
        String::from_utf8_lossy(&commit.stderr)
    );

    fs::create_dir_all(work.join("nested")).unwrap();
    fs::write(work.join("nested/tracked.txt"), b"tracked in nested\n").unwrap();
    fs::write(work.join("agent-imported.txt"), b"agent after git\n").unwrap();
    let save1 = Command::new(binary())
        .args(["save", "-m", "after git import"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        save1.status.success(),
        "first agent save failed: {}",
        String::from_utf8_lossy(&save1.stderr)
    );
    let save1_stdout = String::from_utf8_lossy(&save1.stdout);
    assert!(save1_stdout.contains("saved "), "stdout: {save1_stdout}");
    assert!(save1_stdout.contains("\nproof "), "stdout: {save1_stdout}");

    // Verify WcState was persisted by record_scan with both the imported Git
    // file and the agent's new file.
    {
        let repo = Repo::open(work, LockMode::Read).unwrap();
        let wc_state = WcState::load(&repo).unwrap();
        assert!(
            wc_state
                .records
                .contains_key(b"git-before-agent.txt".as_slice()),
            "WcState missing imported git file"
        );
        assert!(
            wc_state
                .records
                .contains_key(b"agent-imported.txt".as_slice()),
            "WcState missing agent saved file"
        );
    }

    // Verify GIT_IMPORT precedes SAVE in the operation log without a redundant SNAPSHOT.
    let ops_after_save1 = operation_records(work);
    let import_pos = ops_after_save1
        .iter()
        .rposition(|r| r.operation_type == op_type::GIT_IMPORT)
        .expect("expected GIT_IMPORT before agent save");
    let save_pos = ops_after_save1
        .iter()
        .rposition(|r| r.operation_type == op_type::SAVE)
        .expect("expected SAVE for agent save");
    assert!(
        import_pos < save_pos,
        "expected GIT_IMPORT ({import_pos}) < SAVE ({save_pos})"
    );
    assert!(
        !ops_after_save1[import_pos + 1..save_pos]
            .iter()
            .any(|r| r.operation_type == op_type::SNAPSHOT),
        "full-tree agent save should not record a redundant SNAPSHOT between GIT_IMPORT and SAVE"
    );

    // 2. Test `--include` and snapshot warning reporting through the reused scan.
    let big = vec![b'x'; 2 * 1024 * 1024];
    fs::write(work.join("big.bin"), &big).unwrap();
    fs::create_dir_all(work.join("nested/.git")).unwrap();
    let save2 = Command::new(binary())
        .args(["save", "--include", "big.bin", "-m", "include big"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        save2.status.success(),
        "agent save --include failed: {}",
        String::from_utf8_lossy(&save2.stderr)
    );
    let save2_stderr = String::from_utf8_lossy(&save2.stderr);
    assert!(
        save2_stderr.contains("ord: warning:") && save2_stderr.contains("nested"),
        "expected snapshot warning on stderr, got: {save2_stderr}"
    );
    {
        let repo = Repo::open(work, LockMode::Read).unwrap();
        let wc_state = WcState::load(&repo).unwrap();
        assert!(
            wc_state.records.contains_key(b"big.bin".as_slice()),
            "WcState missing --include file"
        );
    }
    fs::remove_dir_all(work.join("nested/.git")).unwrap();

    // 3. Proof failure (UnchangedScan) must leave WcState and oplog untouched.
    let wc_state_path = work.join(".ord/wc-state");
    let wc_before_unchanged = fs::read(&wc_state_path).unwrap();
    let ops_before_unchanged = operation_records(work).len();
    let save_unchanged = Command::new(binary())
        .args(["save", "-m", "unchanged"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        !save_unchanged.status.success(),
        "unchanged agent save unexpectedly succeeded"
    );
    assert_eq!(fs::read(&wc_state_path).unwrap(), wc_before_unchanged);
    assert_eq!(operation_records(work).len(), ops_before_unchanged);

    // 4. Proof creation failure after a changed scan must also leave WcState
    //    and oplog untouched (preserving the RevisionScan safety contract).
    let scan_dir = PathBuf::from(std::env::var("ORD_AGENT_CHILD_SCAN").unwrap());
    let bad_key_dir = scan_dir.join("not-a-key-dir");
    fs::write(&bad_key_dir, b"file-not-dir").unwrap();
    fs::write(work.join("uncommitted-fail.txt"), b"should not persist\n").unwrap();
    let wc_before_fail = fs::read(&wc_state_path).unwrap();
    let ops_before_fail = operation_records(work).len();
    let save_proof_fail = Command::new(binary())
        .args(["save", "-m", "proof failure"])
        .current_dir(work)
        .env("PQVCS_KEY_DIR", &bad_key_dir)
        .output()
        .unwrap();
    assert!(
        !save_proof_fail.status.success(),
        "agent save with invalid PQVCS_KEY_DIR unexpectedly succeeded"
    );
    assert_eq!(fs::read(&wc_state_path).unwrap(), wc_before_fail);
    assert_eq!(operation_records(work).len(), ops_before_fail);
    {
        let repo = Repo::open(work, LockMode::Read).unwrap();
        let wc_state = WcState::load(&repo).unwrap();
        assert!(
            !wc_state
                .records
                .contains_key(b"uncommitted-fail.txt".as_slice()),
            "WcState must not record a file from a failed proof save"
        );
    }
    fs::remove_file(work.join("uncommitted-fail.txt")).unwrap();
}

#[test]
fn agent_save_reuses_proof_scan_and_preserves_invariants() {
    let ord = ord_with_private_key_dir("agent-save-reuse");
    git_test::init_git(&ord, "false");
    let init = git_test::ord_command(&ord, &["init"]).output().unwrap();
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut command = agent_command(&ord, "save-reuse");
    git_test::isolate_git(&mut command, &ord);
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let types: Vec<u64> = indexed_ops(&ord.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
    assert!(types.contains(&op_type::GIT_IMPORT));
    assert!(types.contains(&op_type::SAVE));
    assert!(!types.contains(&op_type::SNAPSHOT));
}

fn scoped_agent_command(
    ord: &OrdHarness,
    mode: &str,
    scopes: &[&str],
    deny_paths: &[&str],
) -> Command {
    let helper = std::env::current_exe().unwrap();
    let mut args: Vec<OsString> = ["agent", "--name", "scoped", "--hours", "1"]
        .into_iter()
        .map(OsString::from)
        .collect();
    for s in scopes {
        args.push(OsString::from("--scope"));
        args.push(OsString::from(s));
    }
    for d in deny_paths {
        args.push(OsString::from("--deny-path"));
        args.push(OsString::from(d));
    }
    args.push(OsString::from("--"));
    args.push(helper.into_os_string());
    for arg in [
        "backend_agent::child_helper",
        "--exact",
        "--ignored",
        "--nocapture",
    ] {
        args.push(OsString::from(arg));
    }
    let mut command = ord.command(args);
    command
        .env("ORD_AGENT_CHILD_MODE", mode)
        .env("ORD_AGENT_CHILD_WORK", ord.work())
        .env("ORD_AGENT_CHILD_SCAN", ord.dir());
    command
}

fn scope_docs_only_child(work: &Path) {
    let run_hex = std::env::var(AGENT_RUN_VAR).unwrap();
    let (delegation, _) = read_delegation(work, &run_hex);
    assert_eq!(delegation.scopes.len(), 1);
    assert_eq!(delegation.scopes[0].patterns, vec![b"docs/**".to_vec()]);

    // In-scope edit succeeds.
    fs::create_dir_all(work.join("docs")).unwrap();
    fs::write(work.join("docs/guide.md"), b"# Guide\n").unwrap();
    let ok_save = Command::new(binary())
        .args(["save", "-m", "update docs"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        ok_save.status.success(),
        "in-scope save failed: {}",
        String::from_utf8_lossy(&ok_save.stderr)
    );

    // Out-of-scope edit fails closed without modifying oplog.
    let ops_before = operation_records(work).len();
    fs::write(work.join("Cargo.toml"), b"[package]\nname = \"oops\"\n").unwrap();
    let bad_save = Command::new(binary())
        .args(["save", "-m", "out of scope"])
        .current_dir(work)
        .output()
        .unwrap();
    assert_eq!(bad_save.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&bad_save.stderr);
    assert!(stderr.contains("Cargo.toml"), "{stderr}");
    assert!(stderr.contains("docs/**"), "{stderr}");
    assert!(stderr.contains("ord restore Cargo.toml"), "{stderr}");
    assert_eq!(operation_records(work).len(), ops_before);

    // Remove the out-of-scope file so end_run can close cleanly.
    fs::remove_file(work.join("Cargo.toml")).unwrap();
}

fn scope_deny_save_and_exit_child(work: &Path) {
    let run_hex = std::env::var(AGENT_RUN_VAR).unwrap();
    let (delegation, _) = read_delegation(work, &run_hex);
    assert_eq!(
        delegation.scopes[0].patterns,
        vec![b"crates/**".to_vec(), b"!crates/Cargo.lock".to_vec()]
    );

    // Edit a denied path inside an allowed glob: ord save must fail closed.
    fs::create_dir_all(work.join("crates")).unwrap();
    fs::write(work.join("crates/Cargo.lock"), b"locked\n").unwrap();
    let ops_before = operation_records(work).len();
    let bad_save = Command::new(binary())
        .args(["save", "-m", "touch denied lockfile"])
        .current_dir(work)
        .output()
        .unwrap();
    assert_eq!(bad_save.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&bad_save.stderr);
    assert!(stderr.contains("crates/Cargo.lock"), "{stderr}");
    assert!(stderr.contains("crates/**"), "{stderr}");
    assert!(stderr.contains("ord restore crates/Cargo.lock"), "{stderr}");
    assert_eq!(operation_records(work).len(), ops_before);
    // Deliberately leave crates/Cargo.lock on disk so end_run must also refuse it.
}

#[test]
fn agent_rejects_invalid_scope_and_deny_path_arguments_before_creating_run() {
    let ord = ord_with_private_key_dir("agent-bad-scope-args");
    init_repository(&ord);
    let ops_before = operation_records(&ord.work()).len();

    for (flag, bad) in [
        ("--scope", ""),
        ("--scope", "../outside"),
        ("--scope", "/etc/passwd"),
        ("--scope", "C:/Windows"),
        ("--scope", "!Cargo.lock"),
        ("--deny-path", ""),
        ("--deny-path", "../outside"),
        ("--deny-path", "/etc/passwd"),
    ] {
        let out = ord.run(["agent", flag, bad, "--", "true"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected failure for {flag} {bad:?}: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid agent arguments"),
            "unexpected stderr for {flag} {bad:?}: {stderr}"
        );
    }
    assert_eq!(operation_records(&ord.work()).len(), ops_before);
    let runs_dir = ord.work().join(".ord/runs");
    if runs_dir.exists() {
        assert_eq!(fs::read_dir(&runs_dir).unwrap().count(), 0);
    }
}

#[test]
fn agent_scope_allows_in_scope_save_and_refuses_out_of_scope_edits() {
    let ord = ord_with_private_key_dir("agent-scope-docs");
    init_repository(&ord);

    let out = scoped_agent_command(&ord, "scope-docs-only", &["docs/**"], &[])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let verify = ord.run(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn agent_deny_path_refuses_save_and_end_run_snapshot() {
    let ord = ord_with_private_key_dir("agent-deny-path");
    init_repository(&ord);
    fs::create_dir_all(ord.work().join("crates")).unwrap();
    fs::write(ord.work().join("crates/lib.rs"), b"pub fn ok() {}\n").unwrap();
    let baseline = ord.run(["save", "-m", "baseline"]);
    assert_eq!(
        baseline.status.code(),
        Some(0),
        "baseline save failed: {}",
        String::from_utf8_lossy(&baseline.stderr)
    );

    let out = scoped_agent_command(
        &ord,
        "scope-deny-save-and-exit",
        &["crates/**"],
        &["crates/Cargo.lock"],
    )
    .output()
    .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected end_run refusal: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("crates/Cargo.lock"), "{stderr}");
    assert!(stderr.contains("ord restore crates/Cargo.lock"), "{stderr}");

    let ops = indexed_ops(&ord.work());
    let types: Vec<u64> = ops.iter().map(|op| op.op_type).collect();
    assert!(!types.contains(&op_type::RUN_CLOSED), "{types:?}");
    assert_eq!(types.last(), Some(&op_type::RUN_END), "{types:?}");

    // The run must not be left dead.
    let list = ord.run(["agent", "list"]);
    assert_eq!(list.status.code(), Some(0));
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(list_stdout.contains("ended"), "{list_stdout}");
    assert!(!list_stdout.contains("dead"), "{list_stdout}");

    // Following the restore hint reverts the rejected file without recording
    // a RUN_CLOSED snapshot.
    let restore = ord.run(["restore", "crates/Cargo.lock"]);
    assert_eq!(
        restore.status.code(),
        Some(0),
        "restore failed: {}",
        String::from_utf8_lossy(&restore.stderr)
    );
    assert!(!ord.work().join("crates/Cargo.lock").exists());
    let types_after: Vec<u64> = indexed_ops(&ord.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert!(
        !types_after.contains(&op_type::RUN_CLOSED),
        "{types_after:?}"
    );

    let verify = ord.run(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

fn signal_edit_and_wait_child(work: &Path) {
    fs::write(work.join("agent-work.txt"), b"from agent\n").unwrap();
    let ready = PathBuf::from(std::env::var("ORD_AGENT_READY_FILE").unwrap());
    fs::write(ready, b"ready\n").unwrap();
    std::thread::sleep(Duration::from_secs(30));
}

#[cfg(unix)]
fn wait_for_ready_file(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for ready file {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[test]
fn agent_sigint_records_run_end_and_preserves_subsequent_human_edit() {
    use std::os::unix::process::CommandExt;

    let ord = ord_with_private_key_dir("agent-sigint-teardown");
    init_repository(&ord);
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    let baseline = ord.run(["save", "-m", "baseline"]);
    assert_eq!(baseline.status.code(), Some(0));

    let ready_file = ord.dir().join("ready");
    let mut command = agent_command(&ord, "signal-edit-and-wait");
    command
        .env("ORD_AGENT_READY_FILE", &ready_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let child = command.spawn().unwrap();
    let pid = child.id();

    wait_for_ready_file(&ready_file);
    // Give ord agent a brief moment to enter child.wait() after spawn.
    std::thread::sleep(Duration::from_millis(100));

    // Send SIGINT to the process group, matching interactive terminal Ctrl-C.
    let kill_status = Command::new("kill")
        .args(["-INT", "--", &format!("-{pid}")])
        .status()
        .unwrap();
    assert!(kill_status.success(), "kill -INT failed: {kill_status}");

    let out = child.wait_with_output().unwrap();
    assert_ne!(
        out.status.code(),
        Some(0),
        "interrupted agent should exit non-zero"
    );

    let ops = indexed_ops(&ord.work());
    let types: Vec<u64> = ops.iter().map(|op| op.op_type).collect();
    assert!(types.contains(&op_type::RUN_START), "{types:?}");
    assert_eq!(types.last(), Some(&op_type::RUN_END), "{types:?}");
    assert!(!types.contains(&op_type::RUN_CLOSED), "{types:?}");

    let run_hex = ops
        .iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .and_then(|op| op.run.as_deref())
        .map(hex::encode)
        .expect("RUN_START must have run id");

    // Make a subsequent human edit and save it.
    fs::write(ord.work().join("human.txt"), b"human edit\n").unwrap();
    let save = ord.run(["save", "-m", "human work"]);
    assert_eq!(
        save.status.code(),
        Some(0),
        "human save failed: {}",
        String::from_utf8_lossy(&save.stderr)
    );

    // Undo the agent run: agent-work.txt is reverted, human.txt is preserved.
    let undo = ord.run(["undo", "--run", &run_hex[..8], "--yes"]);
    assert_eq!(
        undo.status.code(),
        Some(0),
        "undo --run failed: {}",
        String::from_utf8_lossy(&undo.stderr)
    );
    assert!(!ord.work().join("agent-work.txt").exists());
    assert_eq!(
        fs::read_to_string(ord.work().join("human.txt")).unwrap(),
        "human edit\n"
    );

    let verify = ord.run(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[cfg(unix)]
#[test]
fn agent_sigterm_forwards_to_child_records_run_end_and_preserves_human_edit() {
    let ord = ord_with_private_key_dir("agent-sigterm-teardown");
    init_repository(&ord);
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    let baseline = ord.run(["save", "-m", "baseline"]);
    assert_eq!(baseline.status.code(), Some(0));

    let ready_file = ord.dir().join("ready");
    let mut command = agent_command(&ord, "signal-edit-and-wait");
    command
        .env("ORD_AGENT_READY_FILE", &ready_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = command.spawn().unwrap();
    let pid = child.id();

    wait_for_ready_file(&ready_file);
    std::thread::sleep(Duration::from_millis(100));

    // Send SIGTERM directly to ord's PID (not the process group) to verify
    // forwarding to the child.
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(kill_status.success(), "kill -TERM failed: {kill_status}");

    let out = child.wait_with_output().unwrap();
    assert_ne!(
        out.status.code(),
        Some(0),
        "terminated agent should exit non-zero"
    );

    let ops = indexed_ops(&ord.work());
    let types: Vec<u64> = ops.iter().map(|op| op.op_type).collect();
    assert!(types.contains(&op_type::RUN_START), "{types:?}");
    assert_eq!(types.last(), Some(&op_type::RUN_END), "{types:?}");
    assert!(!types.contains(&op_type::RUN_CLOSED), "{types:?}");

    let run_hex = ops
        .iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .and_then(|op| op.run.as_deref())
        .map(hex::encode)
        .expect("RUN_START must have run id");

    fs::write(ord.work().join("human.txt"), b"human after sigterm\n").unwrap();
    let save = ord.run(["save", "-m", "human work"]);
    assert_eq!(
        save.status.code(),
        Some(0),
        "human save failed: {}",
        String::from_utf8_lossy(&save.stderr)
    );

    let undo = ord.run(["undo", "--run", &run_hex[..8], "--yes"]);
    assert_eq!(
        undo.status.code(),
        Some(0),
        "undo --run failed: {}",
        String::from_utf8_lossy(&undo.stderr)
    );
    assert!(!ord.work().join("agent-work.txt").exists());
    assert_eq!(
        fs::read_to_string(ord.work().join("human.txt")).unwrap(),
        "human after sigterm\n"
    );

    let verify = ord.run(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[cfg(unix)]
#[test]
fn agent_second_interrupt_exits_promptly_when_child_ignores_first() {
    use std::os::unix::process::CommandExt;

    let ord = ord_with_private_key_dir("agent-second-signal");
    init_repository(&ord);

    let ready_file = ord.dir().join("ready");
    let mut command = ord.command([
        "agent",
        "--name",
        "hung-child",
        "--hours",
        "1",
        "--",
        "sh",
        "-c",
        "trap '' TERM; printf ready > \"$ORD_AGENT_READY_FILE\"; sleep 30",
    ]);
    command
        .env("ORD_AGENT_READY_FILE", &ready_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = command.spawn().unwrap();
    let pid = child.id();

    wait_for_ready_file(&ready_file);
    std::thread::sleep(Duration::from_millis(100));

    // First SIGTERM is caught by ord and forwarded to sh (which traps/ignores it).
    let kill1 = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(kill1.success());
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_none(),
        "ord agent should still be waiting on the child after the first SIGTERM"
    );

    // Second SIGTERM restores default handling and exits ord promptly.
    let start = Instant::now();
    let kill2 = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(kill2.success());

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "ord agent did not exit promptly after second SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "second signal took too long: {:?}",
        start.elapsed()
    );
    assert!(!status.success());

    // Clean up the backgrounded sleep child process group.
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{pid}")])
        .status();
}

fn proof_warrant_torn_tail_child(work: &Path) {
    fs::write(work.join("warrant-change.txt"), b"warrant scope change\n").unwrap();
    let run_hex = std::env::var(AGENT_RUN_VAR).unwrap();
    let repo_dir = work.join(".ord");
    let oplog_path = repo_dir.join("oplog");
    let mut torn = fs::read(&oplog_path).unwrap();
    let tail: Vec<u8> = torn.iter().take(40).copied().collect();
    torn.extend_from_slice(&tail);
    fs::write(&oplog_path, &torn).unwrap();

    let dir_entries = || {
        let mut names: Vec<String> = fs::read_dir(&repo_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            // `ord agent` holds its startup write lock across `spawn_child` and
            // removes `.ord/lock.info` when dropping `Repo` concurrently with
            // the child starting up.
            .filter(|name| name != "lock.info")
            .collect();
        names.sort();
        names
    };
    let before_entries = dir_entries();

    let out_dir = pqvcs_cli_test_support::TestDir::new("proof-warrant-torn-tail-out");
    let warrant_path = out_dir.path().join("torn-tail.acw");
    let issue = Command::new(binary())
        .args(["proof", "warrant", "--run", &run_hex, "--output"])
        .arg(&warrant_path)
        .current_dir(work)
        .env_remove(AGENT_RUN_VAR)
        .env_remove(AGENT_KEY_VAR)
        .output()
        .unwrap();
    assert!(
        issue.status.success(),
        "proof warrant failed: {}{}",
        String::from_utf8_lossy(&issue.stdout),
        String::from_utf8_lossy(&issue.stderr)
    );
    let stderr = String::from_utf8_lossy(&issue.stderr);
    assert!(
        stderr.contains("warning: the operation log ends in 40 bytes"),
        "expected torn-tail warning on stderr, got: {stderr}"
    );
    assert!(warrant_path.is_file());
    assert_eq!(fs::read(&oplog_path).unwrap(), torn);
    assert_eq!(dir_entries(), before_entries);
}

#[test]
fn proof_warrant_preserves_torn_tail_and_warns() {
    let ord = ord_with_private_key_dir("proof-warrant-torn-tail");
    init_repository(&ord);
    let out = agent_command(&ord, "proof-warrant-torn-tail")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // When `ord agent` closes the run under LockMode::Write, it recovers the
    // 40-byte torn tail into a sidecar and emits the write-recovery warning.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "ord: warning: discarded 40 bytes of an unacknowledged operation log tail into a sidecar file"
        ),
        "expected write-recovery warning from ord agent exit, got: {stderr}"
    );
}

#[test]
fn agent_launches_extensionless_shim_on_path() {
    let ord = ord_with_private_key_dir("agent-shim");
    init_repository(&ord);

    let bin_dir = ord.dir().join("shim-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let args_file = ord.dir().join("shim-args.txt");

    #[cfg(windows)]
    {
        // Include an extensionless POSIX sibling script (matching npm's Windows
        // shim layout) to ensure PATHEXT selects `ord-agent-shim.cmd`.
        fs::write(bin_dir.join("ord-agent-shim"), "#!/bin/sh\nexit 99\n").unwrap();
        fs::write(
            bin_dir.join("ord-agent-shim.cmd"),
            format!(
                "@echo off\r\n\
                 if not defined {AGENT_RUN_VAR} exit /b 2\r\n\
                 if not defined {AGENT_KEY_VAR} exit /b 3\r\n\
                 > \"{}\" echo %~1^|%~2\r\n\
                 > \"shim-output.txt\" echo from-shim\r\n",
                args_file.display()
            ),
        )
        .unwrap();
    }
    #[cfg(not(windows))]
    {
        let script = bin_dir.join("ord-agent-shim");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nset -e\n\
                 test -n \"${AGENT_RUN_VAR}\"\n\
                 test -n \"${AGENT_KEY_VAR}\"\n\
                 printf '%s|%s\\n' \"$1\" \"$2\" > '{}'\n\
                 printf 'from-shim\\n' > shim-output.txt\n",
                args_file.display()
            ),
        )
        .unwrap();
        set_mode(&script, 0o755);
    }

    let mut path_entries = vec![bin_dir];
    if let Some(existing) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&existing));
    }
    let joined_path = std::env::join_paths(path_entries).unwrap();

    let out = ord
        .command([
            "agent",
            "--name",
            "shim-tester",
            "--hours",
            "1",
            "--",
            "ord-agent-shim",
            "alpha",
            "beta gamma",
        ])
        .env("PATH", &joined_path)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(
        fs::read_to_string(&args_file).unwrap().trim(),
        "alpha|beta gamma"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("shim-output.txt"))
            .unwrap()
            .trim(),
        "from-shim"
    );

    let types: Vec<u64> = indexed_ops(&ord.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.first(), Some(&op_type::INIT));
    assert!(types.contains(&op_type::RUN_START));
    assert_eq!(types.last(), Some(&op_type::RUN_END));
}

#[test]
fn agent_missing_command_fails_without_recording_unlaunched_run() {
    let ord = ord_with_private_key_dir("agent-missing-cmd");
    init_repository(&ord);

    let missing = "ord-no-such-command-9f8e7d";
    let out = ord.run([
        "agent",
        "--name",
        "missing-tester",
        "--hours",
        "1",
        "--",
        missing,
    ]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(missing), "stderr: {stderr}");
    assert!(stderr.contains("command not found"), "stderr: {stderr}");

    let ops = indexed_ops(&ord.work());
    assert_eq!(ops.len(), 1, "expected only INIT op, got: {ops:?}");
    assert_eq!(ops[0].op_type, op_type::INIT);

    let runs_dir = ord.work().join(".ord/runs");
    let run_entries = fs::read_dir(&runs_dir)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(
        run_entries, 0,
        "missing command must not create delegation or active lock under .ord/runs"
    );
}
