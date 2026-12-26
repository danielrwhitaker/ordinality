//! Integration tests for save consolidation, signed oplog checkpoints in `ord gc`,
//! `ord verify --full`, open agent run protection, Git bridge continuity, and the
//! derived `.ord/opindex.cache`.

use std::fs;
use std::path::Path;

use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::View;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, LocalOperationRecord, OpLogCheckpoint,
    SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;

fn assert_ok(out: &std::process::Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed ({}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn op_types(work: &Path) -> Vec<u64> {
    let repo = Repo::open(work, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().iter().map(|op| op.op_type).collect()
}

#[test]
fn gc_compacts_oplog_into_signed_checkpoint_archives_prefix_and_verifies_full() {
    let ord = OrdHarness::shared("gc-checkpoint-basic");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");

    for i in 1..=20 {
        fs::write(ord.work().join("file.txt"), format!("version {i}\n")).unwrap();
        assert_ok(
            &ord.run_in_process(["save", "-m", &format!("save {i}")]),
            "save",
        );
    }

    // Native full-tree saves: 1 INIT + 20 SAVE = 21 ops (50% fewer save frames).
    let before_types = op_types(&ord.work());
    assert_eq!(before_types.len(), 21);
    assert_eq!(before_types[0], op_type::INIT);
    assert!(before_types[1..].iter().all(|&t| t == op_type::SAVE));

    let oplog_bytes_before = fs::metadata(ord.work().join(".ord/oplog")).unwrap().len();

    // Compact keeping 4 recent ops.
    let gc_out = ord.run_in_process(["gc", "--keep-ops", "4", "--json"]);
    assert_ok(&gc_out, "gc --keep-ops 4");
    let gc_json = String::from_utf8(gc_out.stdout).unwrap();
    assert!(gc_json.contains("\"oplog_ops_compacted\":17"), "{gc_json}");
    assert!(gc_json.contains("\"archives_pruned\":0"), "{gc_json}");

    let oplog_bytes_after = fs::metadata(ord.work().join(".ord/oplog")).unwrap().len();
    assert!(
        oplog_bytes_after < oplog_bytes_before / 2,
        "expected compacted oplog ({oplog_bytes_after}) < half of before ({oplog_bytes_before})"
    );

    // Active oplog now has [CHECKPOINT, SAVE, SAVE, SAVE, SAVE].
    let after_types = op_types(&ord.work());
    assert_eq!(
        after_types,
        [
            op_type::CHECKPOINT,
            op_type::SAVE,
            op_type::SAVE,
            op_type::SAVE,
            op_type::SAVE,
        ]
    );

    // Both standard verify and --full verify pass.
    assert_ok(&ord.run_in_process(["verify"]), "verify after gc");
    assert_ok(
        &ord.run_in_process(["verify", "--full"]),
        "verify --full after gc",
    );

    // More saves after compaction chain cleanly off the checkpoint, and a second
    // compaction creates a chained checkpoint that `verify --full` validates.
    for i in 21..=26 {
        fs::write(ord.work().join("file.txt"), format!("version {i}\n")).unwrap();
        assert_ok(
            &ord.run_in_process(["save", "-m", &format!("save {i}")]),
            "save after gc",
        );
    }
    assert_ok(&ord.run_in_process(["gc", "--keep-ops", "3"]), "second gc");
    assert_eq!(op_types(&ord.work()).len(), 4);
    assert_eq!(op_types(&ord.work())[0], op_type::CHECKPOINT);
    assert_ok(&ord.run_in_process(["verify"]), "verify after second gc");
    assert_ok(
        &ord.run_in_process(["verify", "--full"]),
        "verify --full across chained checkpoints",
    );

    // Undo and redo still work cleanly within the retained tail.
    assert_ok(&ord.run_in_process(["undo"]), "undo after compaction");
    assert_eq!(
        fs::read_to_string(ord.work().join("file.txt")).unwrap(),
        "version 25\n"
    );
    assert_ok(&ord.run_in_process(["redo"]), "redo after compaction");
    assert_eq!(
        fs::read_to_string(ord.work().join("file.txt")).unwrap(),
        "version 26\n"
    );

    // `--prune-archive` removes archived prefixes; `verify` still passes, `--full` fails.
    let prune_out = ord.run_in_process(["gc", "--keep-ops", "32", "--prune-archive", "--json"]);
    assert_ok(&prune_out, "gc --prune-archive");
    let prune_json = String::from_utf8(prune_out.stdout).unwrap();
    assert!(prune_json.contains("\"archives_pruned\":2"), "{prune_json}");
    assert_ok(
        &ord.run_in_process(["verify"]),
        "verify after prune-archive",
    );
    let full_after_prune = ord.run_in_process(["verify", "--full"]);
    assert!(
        !full_after_prune.status.success(),
        "verify --full must fail after archived prefixes are pruned"
    );
}

#[test]
fn gc_compaction_preserves_open_agent_run_and_active_undo_marks() {
    let ord = OrdHarness::shared("gc-checkpoint-open-run");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");

    for i in 1..=6 {
        fs::write(ord.work().join("a.txt"), format!("v{i}\n")).unwrap();
        assert_ok(
            &ord.run_in_process(["save", "-m", &format!("s{i}")]),
            "save",
        );
    }

    // Record an open agent RUN_START with a valid device-signed Delegation.
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = pqvcs_keystore::KeyStore::file(ord.key_dir().to_path_buf());
        let mut notice = Vec::new();
        let device = pqvcs_cli::keys::device_signer(&repo, &key_store, &mut notice).unwrap();
        let agent_key = KeyPair::generate(Profile::Default).unwrap();
        let run = [0x42u8; 16];
        let now = SystemClock.now();
        let delegation_rec = DelegationRecord {
            delegator: device.key().key_id(),
            agent_public_key: agent_key.public().clone(),
            workload: b"test-agent".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: repo.config().repository.to_vec(),
                patterns: vec![b"**".to_vec()],
                actions: vec![ActionType::Land],
            }],
            not_before: now.saturating_sub(60_000),
            expiry: now.saturating_add(3_600_000),
        };
        let signed_del =
            SignedRecord::sign(&delegation_rec, device.key(), repo.config().profile).unwrap();
        let stored_del = StoredRecord::from_signed(&signed_del);
        let del_id = repo.config().hash.digest(&signed_del.payload);
        let run_dir = repo.dir().join("runs").join(hex::encode(run));
        fs::create_dir_all(&run_dir).unwrap();
        fs::write(run_dir.join("delegation"), stored_del.encode().unwrap()).unwrap();
        let agent_signer = pqvcs_cli::keys::Signer::Agent {
            key: agent_key,
            delegation: signed_del,
            delegation_id: del_id,
            run,
        };
        let cur_view =
            View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        record(
            &repo,
            &mut idx,
            &agent_signer,
            op_type::RUN_START,
            &cur_view,
            &[],
            None,
        )
        .unwrap();
    }

    // Add more device saves after RUN_START so RUN_START falls before `n - keep_ops`.
    for i in 7..=12 {
        fs::write(ord.work().join("a.txt"), format!("v{i}\n")).unwrap();
        assert_ok(
            &ord.run_in_process(["save", "-m", &format!("s{i}")]),
            "save",
        );
    }

    // Compact with keep_ops = 2: RUN_START must NOT be compacted while open
    // (use --force to bypass the pre-prune orphan check for the synthetic run).
    assert_ok(
        &ord.run_in_process(["gc", "--force", "--keep-ops", "2"]),
        "gc with open run",
    );
    let types = op_types(&ord.work());
    assert_eq!(types[0], op_type::CHECKPOINT);
    assert!(
        types.contains(&op_type::RUN_START),
        "open RUN_START must be retained in active oplog: {types:?}"
    );
    assert_ok(&ord.run_in_process(["verify"]), "verify with open run");
    assert_ok(
        &ord.run_in_process(["verify", "--full"]),
        "verify --full with open run",
    );

    // Undo one save so an active UNDO mark exists in the tail, then compact with keep_ops = 1.
    assert_ok(&ord.run_in_process(["undo"]), "undo");
    assert_ok(
        &ord.run_in_process(["gc", "--force", "--keep-ops", "1"]),
        "gc with active undo",
    );
    assert_ok(&ord.run_in_process(["verify"]), "verify with active undo");
    assert_ok(
        &ord.run_in_process(["redo"]),
        "redo after gc with active undo",
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("a.txt")).unwrap(),
        "v12\n"
    );
}

#[test]
fn colocated_save_consolidation_and_gc_compaction_preserve_git_mapping() {
    let ord = OrdHarness::shared("gc-checkpoint-colocated");
    assert_ok(&ord.run_in_process(["init"]), "colocated init");

    for i in 1..=12 {
        fs::write(ord.work().join("app.txt"), format!("rev {i}\n")).unwrap();
        assert_ok(
            &ord.run_in_process(["save", "-m", &format!("colocated {i}")]),
            "colocated save",
        );
    }

    // Colocated full-tree saves: INIT + GIT_EXPORT (2) + 12 * (SAVE + GIT_EXPORT) = 26 ops
    // (33% fewer save frames than the previous 38 ops).
    let before = op_types(&ord.work());
    assert_eq!(
        before.len(),
        26,
        "expected INIT + GIT_EXPORT + 12*(SAVE+GIT_EXPORT): {before:?}"
    );
    assert_eq!(
        before.iter().filter(|&&t| t == op_type::SNAPSHOT).count(),
        0,
        "full-tree colocated saves must not emit SNAPSHOT"
    );

    // Compact keeping 4 ops (last 2 save+export pairs).
    assert_ok(
        &ord.run_in_process(["gc", "--keep-ops", "4"]),
        "colocated gc",
    );
    let after = op_types(&ord.work());
    assert_eq!(after.len(), 5);
    assert_eq!(after[0], op_type::CHECKPOINT);

    assert_ok(&ord.run_in_process(["verify"]), "colocated verify after gc");
    assert_ok(
        &ord.run_in_process(["verify", "--full"]),
        "colocated verify --full after gc",
    );

    // Further saves export cleanly to Git using checkpoint-preserved mapping history.
    fs::write(ord.work().join("app.txt"), "rev 13\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "colocated 13"]),
        "colocated save after gc",
    );
    assert_ok(
        &ord.run_in_process(["verify"]),
        "verify after post-gc export",
    );
    assert_ok(
        &ord.run_in_process(["verify", "--full"]),
        "verify --full after post-gc export",
    );
}

#[test]
fn verify_rejects_tampered_checkpoint_missing_object_and_corrupt_archive() {
    let ord = OrdHarness::shared("verify-tampered-checkpoint");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    for i in 1..=10 {
        fs::write(ord.work().join("f.txt"), format!("v{i}\n")).unwrap();
        assert_ok(
            &ord.run_in_process(["save", "-m", &format!("s{i}")]),
            "save",
        );
    }
    assert_ok(&ord.run_in_process(["gc", "--keep-ops", "3"]), "gc");
    assert_ok(&ord.run_in_process(["verify", "--full"]), "verify clean");

    // 1. Corrupt archive file -> `verify --full` fails, regular `verify` still passes.
    let (cp_id, archive_path) = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let op0 = idx.operation(0).unwrap();
        let cp_id = op0.outputs[1].clone();
        let cp = OpLogCheckpoint::decode(&repo.store().get(&cp_id).unwrap()).unwrap();
        let hex_prefix = hex::encode(&cp.archived_prefix_hash);
        let path = repo.dir().join("oplog-archive").join(format!(
            "{}.oplog.lz4",
            &hex_prefix[..16.min(hex_prefix.len())]
        ));
        (cp_id, path)
    };
    let orig_archive = fs::read(&archive_path).unwrap();
    let mut bad_archive = orig_archive.clone();
    if let Some(last) = bad_archive.last_mut() {
        *last ^= 0xff;
    }
    fs::write(&archive_path, &bad_archive).unwrap();
    assert_ok(
        &ord.run_in_process(["verify"]),
        "regular verify ignores archive",
    );
    assert!(
        !ord.run_in_process(["verify", "--full"]).status.success(),
        "verify --full must reject corrupt archive"
    );
    fs::write(&archive_path, &orig_archive).unwrap();

    // 2. Tamper with CHECKPOINT frame signature -> `verify` fails at position 0.
    let oplog_path = ord.work().join(".ord/oplog");
    let orig_oplog = fs::read(&oplog_path).unwrap();
    {
        let (log, _) = OpLogFile::open_read_only(&oplog_path).unwrap();
        let mut rec0 = log.get(0).unwrap();
        let mut sig_bytes = rec0.signature.bytes().to_vec();
        if let Some(b) = sig_bytes.first_mut() {
            *b ^= 0x01;
        }
        rec0.signature = Signature::new(rec0.signature.alg(), sig_bytes);
        let bad_frame0 = OpLogFile::encode_frame_record(&rec0).unwrap();
        let tail_offset = usize::try_from(log.frames()[1].offset).unwrap();
        let mut tampered = bad_frame0;
        tampered.extend_from_slice(&orig_oplog[tail_offset..]);
        fs::write(&oplog_path, &tampered).unwrap();
    }
    let bad_sig = ord.run_in_process(["verify"]);
    assert!(
        !bad_sig.status.success(),
        "verify must reject tampered checkpoint signature"
    );
    fs::write(&oplog_path, &orig_oplog).unwrap();

    // 3. Remove checkpoint object from loose/pack store -> `verify` fails.
    let obj_path = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        repo.store().object_path(&cp_id)
    };
    if obj_path.exists() {
        fs::remove_file(&obj_path).unwrap();
        let missing_cp = ord.run_in_process(["verify"]);
        assert!(
            !missing_cp.status.success(),
            "verify must reject missing checkpoint object"
        );
    } else {
        // Checkpoint was packed into a packfile during `ord gc`; verify pack integrity.
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let _ = repo.store().get(&cp_id).unwrap();
    }

    // 4. Tamper signer head continuity by rewriting op[0] to a fresh OpLogCheckpoint
    // with a wrong signer head (re-signed would still fail tail op[1] chain check).
    let (bad_cp_op, tail_offset) = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (log, _) = OpLogFile::open_read_only(&oplog_path).unwrap();
        let op0 = log.get_operation(0).unwrap();
        let mut cp = OpLogCheckpoint::decode(&repo.store().get(&op0.outputs[1]).unwrap()).unwrap();
        for (_, head) in &mut cp.signer_heads {
            if let Some(b) = head.first_mut() {
                *b ^= 0xff;
            }
        }
        let bad_cp_id = repo.store().put(&cp.encode().unwrap()).unwrap();
        let key_store = pqvcs_keystore::KeyStore::file(ord.key_dir().to_path_buf());
        let mut notice = Vec::new();
        let device = pqvcs_cli::keys::device_signer(&repo, &key_store, &mut notice).unwrap();
        let new_op0 = LocalOperationRecord {
            outputs: vec![op0.outputs[0].clone(), bad_cp_id],
            previous: cp.signer_head(&device.key().key_id()).unwrap().to_vec(),
            ..op0
        };
        let signed = SignedRecord::sign(&new_op0, device.key(), repo.config().profile).unwrap();
        let stored = StoredRecord::from_signed(&signed);
        (
            OpLogFile::encode_frame_record(&stored).unwrap(),
            usize::try_from(log.frames()[1].offset).unwrap(),
        )
    };
    let mut bad_chain = bad_cp_op;
    bad_chain.extend_from_slice(&orig_oplog[tail_offset..]);
    fs::write(&oplog_path, &bad_chain).unwrap();
    let broken_head = ord.run_in_process(["verify"]);
    assert!(
        !broken_head.status.success(),
        "verify must reject broken signer head continuity from checkpoint"
    );
}

#[test]
fn oplog_index_cache_hits_streams_tail_and_recovers_from_corruption() {
    let ord = OrdHarness::shared("oplog-index-cache");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    for i in 1..=10 {
        fs::write(ord.work().join("k.txt"), format!("v{i}\n")).unwrap();
        assert_ok(
            &ord.run_in_process(["save", "-m", &format!("s{i}")]),
            "save",
        );
    }

    let cache_file = ord.work().join(".ord/opindex.cache");
    assert!(cache_file.is_file(), "save should populate opindex.cache");

    // Repeated read-only opens (`ord status`) must not rewrite opindex.cache.
    let cache_before = fs::read(&cache_file).unwrap();
    assert_ok(&ord.run_in_process(["status"]), "status 1");
    assert_ok(&ord.run_in_process(["status"]), "status 2");
    assert_eq!(
        fs::read(&cache_file).unwrap(),
        cache_before,
        "read-only status must not rewrite opindex.cache"
    );

    // Corrupting the cache falls back cleanly to a full streaming scan without failing.
    let mut corrupt = cache_before.clone();
    if let Some(byte) = corrupt.last_mut() {
        *byte ^= 0xaa;
    }
    fs::write(&cache_file, &corrupt).unwrap();
    assert_ok(&ord.run_in_process(["status"]), "status with corrupt cache");

    // Next write command (`ord save`) rebuilds a valid cache that subsequent `ord status` uses.
    fs::write(ord.work().join("k.txt"), "v11\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "s11"]),
        "save rebuilds cache",
    );
    let cache_rebuilt = fs::read(&cache_file).unwrap();
    assert_ne!(cache_rebuilt, corrupt, "save must replace corrupt cache");
    assert_ok(&ord.run_in_process(["status"]), "status uses rebuilt cache");

    // Compaction invalidates stale cache; subsequent save rebuilds it and preserves signer heads.
    assert_ok(&ord.run_in_process(["gc", "--keep-ops", "3"]), "gc");
    assert!(
        !cache_file.exists(),
        "gc compaction should invalidate opindex.cache"
    );
    assert_ok(&ord.run_in_process(["status"]), "status after gc");
    assert_ok(&ord.run_in_process(["verify"]), "verify after gc");

    fs::write(ord.work().join("k.txt"), "v12\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "s12"]),
        "save after gc rebuilds cache",
    );
    assert!(
        cache_file.is_file(),
        "save after gc should rebuild opindex.cache"
    );
    fs::write(ord.work().join("k.txt"), "v13\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "s13"]),
        "second save after gc hits rebuilt cache",
    );
    assert_ok(
        &ord.run_in_process(["verify"]),
        "verify after post-gc saves",
    );
    assert_ok(
        &ord.run_in_process(["verify", "--full"]),
        "verify --full after post-gc saves",
    );
}
