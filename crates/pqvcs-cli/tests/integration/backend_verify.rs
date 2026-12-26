//! Signature-dependent `ord verify` regression tests.

use std::fs;

use pqvcs_cli::commands::verify::Summary;
use pqvcs_cli::keys::{ensure_signer_file, signer_path, Signer};
use pqvcs_cli::CliError;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, GitCommitRecord, GitId, GitObjectType, GitSyncRecord, HeadState, ObjectFormat,
    Origin,
};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{op_type, LocalOperationRecord, SignedRecord, StoredRecord};
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::fixture::{frames, write_frames, Hist, HistSigner, Item};
use pqvcs_cli_test_support::{OrdHarness, TestDir};

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

fn history(name: &str) -> (OrdHarness, Hist) {
    let ord = OrdHarness::new(name);
    let mut h = Hist::new(&ord.work(), HashAlgorithm::Sha384, Profile::Default);
    h.init();
    (ord, h)
}

fn revision(h: &Hist, tag: u8, parents: &[ObjectId]) -> ObjectId {
    h.put(&Change {
        id: ChangeId([tag; 16]),
        parents: parents.to_vec(),
        predecessors: vec![],
        tree: h.tree(&[]),
        description: format!("revision {tag}").into_bytes(),
        time: 0,
    })
}

fn commit_body(parents: &[GitId], message: &str) -> Vec<u8> {
    let tree = git_object_id(FORMAT, GitObjectType::Tree, b"");
    let mut body = format!("tree {}\n", hex::encode(tree.bytes()));
    for parent in parents {
        body.push_str(&format!("parent {}\n", hex::encode(parent.bytes())));
    }
    body.push_str(
        "author Test <test@example.invalid> 0 +0000\n\
         committer Test <test@example.invalid> 0 +0000\n\n",
    );
    body.push_str(message);
    body.push('\n');
    body.into_bytes()
}

fn store_commit_record(h: &Hist, git: GitId, body: Vec<u8>, revision: &ObjectId) -> ObjectId {
    let record =
        GitCommitRecord::new(git, body, revision.clone(), Origin::Observed, vec![]).unwrap();
    h.put(&record)
}

fn store_commit(
    h: &Hist,
    revision: &ObjectId,
    parents: &[GitId],
    message: &str,
) -> (GitId, ObjectId) {
    let body = commit_body(parents, message);
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let record = store_commit_record(h, git.clone(), body, revision);
    (git, record)
}

fn import(h: &mut Hist, commits: &[ObjectId], revisions: &[ObjectId]) {
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        commits.to_vec(),
        revisions.to_vec(),
    )
    .unwrap();
    h.git_sync(op_type::GIT_IMPORT, &sync);
}

fn bridge_verify_failure(h: &Hist) -> (u64, String) {
    match h.verify() {
        Err(CliError::Verify { position, reason }) => (position, reason),
        other => panic!("expected a verify failure, got {other:?}"),
    }
}

fn put_raw_object(h: &Hist, bytes: &[u8]) -> ObjectId {
    let id = ObjectId::of_encoded(h.alg(), bytes);
    let path = h.repo().store().object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
    id
}

#[test]
fn an_unreadable_signer_entry_does_not_hide_operation_signature_failures() {
    let ord = OrdHarness::new("verify-unreadable-signer");
    let mut h = Hist::new(&ord.work(), HashAlgorithm::Sha384, Profile::Default);
    h.init();
    h.snapshot(&[(b"a.txt".to_vec(), Item::File(b"one".to_vec()))]);
    h.close();

    let name = hex::encode([0u8; 48]);
    fs::create_dir(h.ord().join("signers").join(&name)).unwrap();
    let out = ord.run_in_process(["verify"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains(&format!(
            "verification failed at operation 2: signer file {name} can't be read:"
        )),
        "{stderr}"
    );

    let oplog = h.ord().join("oplog");
    let mut bodies = frames(&oplog);
    let mut stored = StoredRecord::decode(&bodies[1]).unwrap();
    let n = stored.payload.len();
    stored.payload[n - 1] ^= 1;
    bodies[1] = stored.encode().unwrap();
    write_frames(&oplog, &bodies);

    let out = ord.run_in_process(["verify"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("verification failed at operation 1: the signature doesn't verify"),
        "{stderr}"
    );
}

#[test]
fn an_unreadable_delegator_signer_file_is_reported_as_unreadable_not_missing() {
    let ord = OrdHarness::new("verify-unreadable-delegator");
    let mut h = Hist::new(&ord.work(), HashAlgorithm::Sha384, Profile::Default);
    h.init();
    h.snapshot(&[(b"a.txt".to_vec(), Item::File(b"one".to_vec()))]);
    // A second device key that signs only the run's Delegation.
    let delegator = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    ensure_signer_file(h.repo(), delegator.key().public()).unwrap();
    let path = signer_path(h.repo(), &delegator.key().key_id());
    let device = std::mem::replace(&mut h.device, HistSigner::from(delegator));
    let agent = h.agent([9; 16], 8);
    h.device = device;
    h.run_start(&agent);
    h.close();
    assert!(ord.run_in_process(["verify"]).status.success());

    let name = path.file_name().unwrap().to_str().unwrap().to_owned();
    let run = "09".repeat(16);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let out = ord.run_in_process(["verify"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains(&format!(
            "verification failed at operation 2: the delegation of agent run {run} is from a key whose signer file {name} can't be read:"
        )),
        "{stderr}"
    );

    fs::remove_dir(&path).unwrap();
    let out = ord.run_in_process(["verify"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains(&format!(
            "verification failed at operation 2: the delegation of agent run {run} is from a key with no signer file"
        )),
        "{stderr}"
    );
}

#[test]
fn verify_accepts_git_parents_mapped_earlier_in_the_same_operation() {
    let (_ord, mut h) = history("verify-git-parent-chain");
    let base_rev = revision(&h, 1, &[]);
    let (base_git, base_record) = store_commit(&h, &base_rev, &[], "base");
    let child_rev = revision(&h, 2, std::slice::from_ref(&base_rev));
    let (_child_git, child_record) = store_commit(&h, &child_rev, &[base_git], "child");

    import(&mut h, &[base_record, child_record], &[base_rev, child_rev]);

    h.verify().unwrap();
}

#[test]
fn verify_rejects_a_git_commit_record_with_a_wrong_body() {
    let (_ord, mut h) = history("verify-git-wrong-body");
    let rev = revision(&h, 1, &[]);
    let good_body = commit_body(&[], "good");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &good_body);
    let mut wrong_body = good_body;
    wrong_body.extend_from_slice(b"tampered\n");
    let record = store_commit_record(&h, git, wrong_body, &rev);

    import(&mut h, &[record], &[rev]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("Git_ID that doesn't match its body"),
        "{reason}"
    );
}

#[test]
fn verify_rejects_a_git_commit_record_with_a_wrong_git_id() {
    let (_ord, mut h) = history("verify-git-wrong-id");
    let rev = revision(&h, 1, &[]);
    let body = commit_body(&[], "good");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let mut wrong = git.bytes().to_vec();
    wrong[0] ^= 1;
    let wrong = GitId::new(FORMAT, &wrong).unwrap();
    let record = store_commit_record(&h, wrong, body, &rev);

    import(&mut h, &[record], &[rev]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("Git_ID that doesn't match its body"),
        "{reason}"
    );
}

#[test]
fn verify_rejects_a_git_commit_record_whose_body_does_not_parse() {
    let (_ord, mut h) = history("verify-git-malformed-body");
    let rev = revision(&h, 1, &[]);
    let body = b"tree not-hex\nauthor Test <test@example.invalid> 0 +0000\ncommitter Test <test@example.invalid> 0 +0000\n\nbad\n".to_vec();
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let record = store_commit_record(&h, git, body, &rev);

    import(&mut h, &[record], &[rev]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("commit body that doesn't parse"),
        "{reason}"
    );
}

#[test]
fn verify_rejects_git_parents_that_do_not_match_the_revisions_parents() {
    let (_ord, mut h) = history("verify-git-parent-mismatch");
    let base_rev = revision(&h, 1, &[]);
    let (base_git, base_record) = store_commit(&h, &base_rev, &[], "base");
    import(&mut h, &[base_record], &[base_rev]);

    let child_rev = revision(&h, 2, &[]);
    let (_child_git, child_record) = store_commit(&h, &child_rev, &[base_git], "child");
    import(&mut h, &[child_record], &[child_rev]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 2);
    assert!(
        reason.contains("aren't the revision's parents in order"),
        "{reason}"
    );
}

#[test]
fn verify_rejects_one_git_id_mapped_to_two_revisions() {
    let (_ord, mut h) = history("verify-git-duplicate-id");
    let first_rev = revision(&h, 1, &[]);
    let body = commit_body(&[], "shared");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let first = store_commit_record(&h, git.clone(), body.clone(), &first_rev);
    import(&mut h, &[first], &[first_rev]);

    let second_rev = revision(&h, 2, &[]);
    let second = store_commit_record(&h, git, body, &second_rev);
    import(&mut h, &[second], &[second_rev]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 2);
    assert!(
        reason.contains("maps its Git_ID to two revisions"),
        "{reason}"
    );
}

#[test]
fn verify_rejects_an_undecodable_git_commit_record_at_the_operation_naming_it() {
    let (_ord, mut h) = history("verify-git-undecodable-record");
    let rev = revision(&h, 1, &[]);
    let (_git, good_record) = store_commit(&h, &rev, &[], "good");
    let good = h.repo().store().get(&good_record).unwrap();
    let bad = put_raw_object(&h, &good[..good.len() - 1]);

    import(&mut h, &[bad], &[rev]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(reason.contains("doesn't decode"), "{reason}");
}

#[test]
fn verify_rejects_mapped_git_parents_in_the_wrong_order() {
    let (_ord, mut h) = history("verify-git-parent-order");
    let first_rev = revision(&h, 1, &[]);
    let (first_git, first_record) = store_commit(&h, &first_rev, &[], "first");
    let second_rev = revision(&h, 2, &[]);
    let (second_git, second_record) = store_commit(&h, &second_rev, &[], "second");
    import(
        &mut h,
        &[first_record, second_record],
        &[first_rev.clone(), second_rev.clone()],
    );

    let child_rev = revision(&h, 3, &[first_rev, second_rev]);
    let (_child_git, child_record) =
        store_commit(&h, &child_rev, &[second_git, first_git], "child");
    import(&mut h, &[child_record], &[child_rev]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 2);
    assert!(
        reason.contains("aren't the revision's parents in order"),
        "{reason}"
    );
}

#[test]
fn verify_ignores_boundary_git_parents_the_mapping_does_not_hold() {
    let (_ord, mut h) = history("verify-git-boundary-parent");
    let boundary = GitId::new(FORMAT, &vec![9; FORMAT.digest_len()]).unwrap();
    let rev = revision(&h, 1, &[]);
    let body = commit_body(std::slice::from_ref(&boundary), "boundary child");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let record = h.put(
        &GitCommitRecord::with_boundary_parents(
            git,
            body,
            rev.clone(),
            Origin::Observed,
            vec![],
            vec![boundary],
        )
        .unwrap(),
    );

    import(&mut h, &[record], &[rev]);

    h.verify().unwrap();
}

#[test]
fn verify_rejects_a_git_commit_record_reached_outside_a_sync_record() {
    let (_ord, mut h) = history("verify-git-record-in-tree");
    let rev = revision(&h, 1, &[]);
    let good_body = commit_body(&[], "good");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &good_body);
    let mut wrong_body = good_body;
    wrong_body.extend_from_slice(b"tampered\n");
    let record = store_commit_record(&h, git, wrong_body, &rev);

    h.snapshot(&[(b"record".to_vec(), Item::Target(record))]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("Git_ID that doesn't match its body"),
        "{reason}"
    );
}

#[test]
fn verify_rejects_a_sync_record_that_lists_a_child_before_its_parent() {
    let (_ord, mut h) = history("verify-git-child-first");
    let base_rev = revision(&h, 1, &[]);
    let (base_git, base_record) = store_commit(&h, &base_rev, &[], "base");
    let child_rev = revision(&h, 2, &[]);
    let (_child_git, child_record) = store_commit(&h, &child_rev, &[base_git], "child");

    import(&mut h, &[child_record, base_record], &[child_rev, base_rev]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("lists a child before its parent"),
        "{reason}"
    );
}

fn two_operation_history(root: &std::path::Path) -> Hist {
    let mut h = Hist::new(root, HashAlgorithm::Sha384, Profile::Default);
    h.init();
    h.snapshot(&[(b"a.txt".to_vec(), Item::File(b"one".to_vec()))]);
    h
}

fn valid_sync() -> GitSyncRecord {
    GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![],
        vec![],
    )
    .unwrap()
}

fn forged_operation(
    h: &Hist,
    operation_type: u64,
    inputs: Vec<ObjectId>,
    outputs: Vec<ObjectId>,
) -> LocalOperationRecord {
    let signer = h.device.key().key_id();
    LocalOperationRecord {
        operation_type,
        repository: h.repo().config().repository.to_vec(),
        signer,
        delegation: None,
        agent_run: None,
        previous: h.idx().head(&signer).unwrap().to_vec(),
        inputs,
        outputs,
        client_time: 0,
    }
}

fn append_detached(h: &mut Hist, rec: &LocalOperationRecord) {
    h.idx = None;
    let signed = SignedRecord::sign(rec, h.device.key(), h.profile).unwrap();
    let (mut log, _) = OpLogFile::open(h.ord().join("oplog")).unwrap();
    log.append(&StoredRecord::from_signed(&signed)).unwrap();
    drop(log);
    h.close();
}

fn verify_failure(r: Result<Summary, CliError>) -> (u64, String) {
    match r {
        Err(CliError::Verify { position, reason }) => (position, reason),
        other => panic!("expected a verify failure, got {other:?}"),
    }
}

fn put_raw(h: &Hist, bytes: &[u8]) -> ObjectId {
    let id = ObjectId::of_encoded(h.alg(), bytes);
    let path = h.repo().store().object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
    id
}

#[test]
fn a_git_export_with_the_wrong_number_of_outputs_fails_at_the_operation() {
    let dir = TestDir::new("verify-git-export-output-count");
    let mut h = two_operation_history(dir.path());
    let view = h.idx().current_view().unwrap().clone();
    let rec = forged_operation(&h, op_type::GIT_EXPORT, vec![view.clone()], vec![view]);
    append_detached(&mut h, &rec);
    let (position, reason) = verify_failure(h.verify());
    assert_eq!(position, 2);
    assert!(reason.contains("wrong number of outputs"), "{reason}");
}

#[test]
fn a_git_export_whose_view_changes_fails_at_the_operation() {
    let dir = TestDir::new("verify-git-export-view-change");
    let mut h = two_operation_history(dir.path());
    let input = h.idx().current_view().unwrap().clone();
    let first_view = h.idx().ops()[0].output_view.clone();
    let sync = h.put(&valid_sync());
    let rec = forged_operation(&h, op_type::GIT_EXPORT, vec![input], vec![first_view, sync]);
    append_detached(&mut h, &rec);
    let (position, reason) = verify_failure(h.verify());
    assert_eq!(position, 2);
    assert!(reason.contains("must keep the view unchanged"), "{reason}");
}

#[test]
fn a_second_init_is_rejected_at_the_operation() {
    let dir = TestDir::new("verify-second-init");
    let mut h = two_operation_history(dir.path());
    let view = h.idx().current_view().unwrap().clone();
    let rec = forged_operation(&h, op_type::INIT, vec![], vec![view.clone(), view]);
    append_detached(&mut h, &rec);
    let (position, reason) = verify_failure(h.verify());
    assert_eq!(position, 2);
    assert!(
        reason.contains("init or checkpoint must be the first operation, and only the first"),
        "{reason}"
    );
}

#[test]
fn operations_with_the_wrong_number_of_inputs_are_rejected_at_the_operation() {
    for (operation_type, inputs, outputs, name) in [
        (op_type::SNAPSHOT, 0, 2, "snapshot-without-input"),
        (op_type::SNAPSHOT, 2, 2, "snapshot-with-two-inputs"),
        (op_type::UNDO, 1, 1, "undo-with-one-input"),
    ] {
        let dir = TestDir::new(&format!("verify-{name}"));
        let mut h = two_operation_history(dir.path());
        let view = h.idx().current_view().unwrap().clone();
        let rec = forged_operation(
            &h,
            operation_type,
            vec![view.clone(); inputs],
            vec![view; outputs],
        );
        append_detached(&mut h, &rec);
        let (position, reason) = verify_failure(h.verify());
        assert_eq!(position, 2, "{name}");
        assert!(
            reason.contains("wrong number of inputs"),
            "{name}: {reason}"
        );
    }
}

#[test]
fn a_run_start_signed_by_a_device_key_is_rejected_at_the_operation() {
    let dir = TestDir::new("verify-device-run-start");
    let mut h = two_operation_history(dir.path());
    let view = h.idx().current_view().unwrap().clone();
    let rec = forged_operation(&h, op_type::RUN_START, vec![view.clone()], vec![view]);
    append_detached(&mut h, &rec);
    let (position, reason) = verify_failure(h.verify());
    assert_eq!(position, 2);
    assert!(
        reason.contains("can't be signed by this kind of key"),
        "{reason}"
    );
}

#[test]
fn a_run_closed_signed_by_an_agent_key_is_rejected_at_the_operation() {
    let dir = TestDir::new("verify-agent-run-closed");
    let mut h = two_operation_history(dir.path());
    let agent = h.agent([7; 16], 8);
    let view = h.idx().current_view().unwrap().clone();
    let mut rec = forged_operation(
        &h,
        op_type::RUN_CLOSED,
        vec![view.clone(), view.clone()],
        vec![view],
    );
    let Signer::Agent {
        delegation_id, run, ..
    } = &agent
    else {
        panic!("fixture agent is not an agent signer")
    };
    rec.signer = agent.key().key_id();
    rec.delegation = Some(delegation_id.clone());
    rec.agent_run = Some(run.to_vec());
    rec.previous = h.alg().zero();
    rec.client_time = SystemClock.now();
    h.append_raw(Some(&agent), &rec);

    let (position, reason) = verify_failure(h.verify());
    assert_eq!(position, 2);
    assert!(
        reason.contains("can't be signed by this kind of key"),
        "{reason}"
    );
}

#[test]
fn an_unknown_operation_type_is_rejected_at_the_operation() {
    let dir = TestDir::new("verify-unknown-operation-type");
    let mut h = two_operation_history(dir.path());
    let view = h.idx().current_view().unwrap().clone();
    let rec = forged_operation(&h, 26, vec![view.clone()], vec![view]);
    append_detached(&mut h, &rec);
    let (position, reason) = verify_failure(h.verify());
    assert_eq!(position, 2);
    assert!(reason.contains("unknown operation type 26"), "{reason}");
}

fn undecodable_git_sync_fails(operation_type: u64, name: &str) {
    let dir = TestDir::new(&format!("verify-{name}-undecodable-sync"));
    let mut h = two_operation_history(dir.path());
    let view = h.idx().current_view().unwrap().clone();
    let mut bytes = valid_sync().encode().unwrap();
    bytes.pop();
    let sync = put_raw(&h, &bytes);
    let rec = forged_operation(&h, operation_type, vec![view.clone()], vec![view, sync]);
    append_detached(&mut h, &rec);
    let (position, reason) = verify_failure(h.verify());
    assert_eq!(position, 2);
    assert!(reason.contains("doesn't decode"), "{reason}");
}

#[test]
fn git_sync_operations_whose_sync_record_does_not_decode_fail_at_the_operation() {
    undecodable_git_sync_fails(op_type::GIT_IMPORT, "git-import");
    undecodable_git_sync_fails(op_type::GIT_EXPORT, "git-export");
}

fn commit_body_with_change(
    format: ObjectFormat,
    parents: &[GitId],
    change_id: Option<ChangeId>,
    message: &str,
) -> Vec<u8> {
    let tree = git_object_id(format, GitObjectType::Tree, b"");
    let mut body = format!("tree {}\n", hex::encode(tree.bytes()));
    for parent in parents {
        body.push_str(&format!("parent {}\n", hex::encode(parent.bytes())));
    }
    body.push_str(
        "author Test <test@example.invalid> 0 +0000\n\
         committer Test <test@example.invalid> 0 +0000\n",
    );
    if let Some(change_id) = change_id {
        body.push_str(&format!("ord-change {}\n", change_id.render()));
    }
    body.push('\n');
    body.push_str(message);
    body.push('\n');
    body.into_bytes()
}

fn export(h: &mut Hist, format: ObjectFormat, commits: &[ObjectId], revisions: &[ObjectId]) {
    let sync = GitSyncRecord::new(
        format,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        commits.to_vec(),
        revisions.to_vec(),
    )
    .unwrap();
    h.git_sync(op_type::GIT_EXPORT, &sync);
}

#[test]
fn verify_rejects_mismatched_object_format_across_sync_commit_and_git_link() {
    // 1. GitSyncRecord format disagrees with .ord/git/config.
    let (_ord, mut h) = history("verify-git-format-config");
    let git_dir = h.ord().join("git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(git_dir.join("config"), "format = 1\nobject_format = sha1\n").unwrap();
    let sync_sha256 = GitSyncRecord::new(
        ObjectFormat::Sha256,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![],
        vec![],
    )
    .unwrap();
    h.git_sync(op_type::GIT_IMPORT, &sync_sha256);
    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(reason.contains("uses Git object format"), "{reason}");

    // 2. GitCommitRecord format disagrees with GitSyncRecord format.
    let (_ord, mut h) = history("verify-git-format-commit");
    let rev = revision(&h, 1, &[]);
    let body256 = commit_body_with_change(ObjectFormat::Sha256, &[], None, "sha256 commit");
    let git256 = git_object_id(ObjectFormat::Sha256, GitObjectType::Commit, &body256);
    let rec256 = h.put(
        &GitCommitRecord::new(git256, body256, rev.clone(), Origin::Observed, vec![]).unwrap(),
    );
    import(&mut h, &[rec256], &[rev]);
    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(reason.contains("uses Git object format"), "{reason}");

    // 3. Reachable GitLink format disagrees with repository format.
    let (_ord, mut h) = history("verify-git-format-link");
    let rev = revision(&h, 1, &[]);
    let (_git, rec) = store_commit(&h, &rev, &[], "sha1 commit");
    import(&mut h, &[rec], &[rev]);
    let link256 = h.put(&pqvcs_kernel::git::GitLink {
        id: GitId::new(ObjectFormat::Sha256, &[0x77; 32]).unwrap(),
    });
    h.snapshot(&[(b"sub".to_vec(), Item::Target(link256))]);
    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 2);
    assert!(reason.contains("uses Git object format"), "{reason}");
}

#[test]
fn verify_rejects_wrong_commit_origin_for_import_and_export() {
    // Origin::Exported inside GIT_IMPORT fails at op 1.
    let (_ord, mut h) = history("verify-git-origin-import");
    let rev = revision(&h, 1, &[]);
    let body = commit_body_with_change(FORMAT, &[], Some(ChangeId([1; 16])), "exported");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let rec =
        h.put(&GitCommitRecord::new(git, body, rev.clone(), Origin::Exported, vec![]).unwrap());
    import(&mut h, &[rec], &[rev]);
    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("has origin Exported instead of Observed"),
        "{reason}"
    );

    // Origin::Observed inside GIT_EXPORT fails at op 1.
    let (_ord, mut h) = history("verify-git-origin-export");
    let rev = revision(&h, 1, &[]);
    let (_git, rec) = store_commit(&h, &rev, &[], "observed");
    export(&mut h, FORMAT, &[rec], &[]);
    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("has origin Observed instead of Exported"),
        "{reason}"
    );
}

#[test]
fn verify_rejects_missing_or_wrong_change_header_on_exported_commits() {
    // Missing ord-change header on a newly exported commit fails at op 1.
    let (_ord, mut h) = history("verify-git-missing-change-header");
    let rev = revision(&h, 1, &[]);
    let body = commit_body_with_change(FORMAT, &[], None, "no header");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let rec = h.put(&GitCommitRecord::new(git, body, rev, Origin::Exported, vec![]).unwrap());
    export(&mut h, FORMAT, &[rec], &[]);
    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(reason.contains("missing an ord-change header"), "{reason}");

    // Wrong ord-change header on an exported commit fails at op 1.
    let (_ord, mut h) = history("verify-git-wrong-change-header");
    let rev = revision(&h, 1, &[]);
    let body = commit_body_with_change(FORMAT, &[], Some(ChangeId([9; 16])), "wrong header");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let rec = h.put(&GitCommitRecord::new(git, body, rev, Origin::Exported, vec![]).unwrap());
    export(&mut h, FORMAT, &[rec], &[]);
    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("ord-change header that doesn't match"),
        "{reason}"
    );
}

#[test]
fn verify_rejects_invalid_sync_revisions_on_import_and_export() {
    // GIT_IMPORT with missing revisions fails at op 1.
    let (_ord, mut h) = history("verify-git-import-bad-revisions");
    let rev = revision(&h, 1, &[]);
    let (_git, rec) = store_commit(&h, &rev, &[], "imported");
    import(&mut h, &[rec], &[]);
    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("git import sync record revisions do not match"),
        "{reason}"
    );

    // GIT_EXPORT with non-empty revisions fails at op 1.
    let (_ord, mut h) = history("verify-git-export-nonempty-revisions");
    let rev = revision(&h, 1, &[]);
    let body = commit_body_with_change(FORMAT, &[], Some(ChangeId([1; 16])), "exported");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let rec =
        h.put(&GitCommitRecord::new(git, body, rev.clone(), Origin::Exported, vec![]).unwrap());
    export(&mut h, FORMAT, &[rec], &[rev]);
    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("git export sync record must not list created revisions"),
        "{reason}"
    );
}

#[test]
fn verify_allows_boundary_parent_child_first_and_rejects_bogus_boundary_parent() {
    // Child listed before parent passes when parent is explicitly recorded in boundary_parents.
    let (_ord, mut h) = history("verify-git-boundary-child-first");
    let base_rev = revision(&h, 1, &[]);
    let (base_git, base_record) = store_commit(&h, &base_rev, &[], "base");
    let child_rev = revision(&h, 2, &[]);
    let child_body = commit_body(std::slice::from_ref(&base_git), "shallow child");
    let child_git = git_object_id(FORMAT, GitObjectType::Commit, &child_body);
    let child_record = h.put(
        &GitCommitRecord::with_boundary_parents(
            child_git,
            child_body,
            child_rev.clone(),
            Origin::Observed,
            vec![],
            vec![base_git],
        )
        .unwrap(),
    );
    import(&mut h, &[child_record, base_record], &[child_rev, base_rev]);
    h.verify().unwrap();

    // Bogus boundary_parents entry not present in commit body fails at op 1.
    let (_ord, mut h) = history("verify-git-bogus-boundary-parent");
    let rev = revision(&h, 1, &[]);
    let body = commit_body(&[], "root");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let bogus = GitId::new(FORMAT, &[0x55; 20]).unwrap();
    let rec = h.put(
        &GitCommitRecord::with_boundary_parents(
            git,
            body,
            rev.clone(),
            Origin::Observed,
            vec![],
            vec![bogus],
        )
        .unwrap(),
    );
    import(&mut h, &[rec], &[rev]);
    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("boundary parent not present in its commit body"),
        "{reason}"
    );
}

#[test]
fn verify_and_mapping_replay_reject_unmapped_non_boundary_parents() {
    // 1. Forged commit with a sole unmapped non-boundary parent fails in both ord verify and mapping replay.
    let (_ord, mut h) = history("verify-git-unmapped-non-boundary");
    let unmapped = GitId::new(FORMAT, &vec![0x77; FORMAT.digest_len()]).unwrap();
    let rev = revision(&h, 1, &[]);
    let (_git, record) = store_commit(&h, &rev, std::slice::from_ref(&unmapped), "forged child");

    import(&mut h, &[record], &[rev]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("aren't the revision's parents in order"),
        "{reason}"
    );
    let err = pqvcs_cli::git::mapping::load(h.repo(), h.idx()).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::GitData(
                "a Git commit record has mapped parents that do not match its revision"
            )
        ),
        "unexpected mapping replay error: {err:?}"
    );

    // 2. Forged commit combining a valid mapped parent with an extra unmapped non-boundary parent
    // fails in both ord verify and mapping replay.
    let (_ord, mut h) = history("verify-git-mixed-unmapped-non-boundary");
    let base_rev = revision(&h, 1, &[]);
    let (base_git, base_record) = store_commit(&h, &base_rev, &[], "base");
    import(&mut h, &[base_record], std::slice::from_ref(&base_rev));

    let child_rev = revision(&h, 2, &[base_rev]);
    let (_child_git, child_record) = store_commit(
        &h,
        &child_rev,
        &[base_git, unmapped.clone()],
        "mixed forged child",
    );
    import(&mut h, &[child_record], &[child_rev]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 2);
    assert!(
        reason.contains("aren't the revision's parents in order"),
        "{reason}"
    );
    let err = pqvcs_cli::git::mapping::load(h.repo(), h.idx()).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::GitData(
                "a Git commit record has mapped parents that do not match its revision"
            )
        ),
        "unexpected mapping replay error: {err:?}"
    );

    // 3. Out-of-sync reachable commit with an unmapped non-boundary parent also fails ord verify.
    let (_ord, mut h) = history("verify-git-out-of-sync-unmapped");
    let rev = revision(&h, 1, &[]);
    let (_git, record) = store_commit(&h, &rev, &[unmapped], "out-of-sync forged");
    h.snapshot(&[(b"record".to_vec(), Item::Target(record))]);

    let (position, reason) = bridge_verify_failure(&h);
    assert_eq!(position, 1);
    assert!(
        reason.contains("aren't the revision's parents in order"),
        "{reason}"
    );
}
