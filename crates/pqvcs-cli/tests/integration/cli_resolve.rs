//! CLI integration tests for `ord resolve`.

use std::fs;

use pqvcs_cli::keys::{device_signer, publish_delegation, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_cli::wc::state::{PathState, WcState};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::common::{Sor, TestDir};

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn key_store(sor: &Sor) -> KeyStore {
    KeyStore::file(sor.key_dir())
}

fn init_repo(sor: &Sor) {
    let repo = Repo::init(&sor.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(sor);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(revision.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        &[revision],
        None,
    )
    .unwrap();
}

fn with_write_repo<T>(sor: &Sor, f: impl FnOnce(&Repo, &mut OpIndex, &Signer) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(sor);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    f(&repo, &mut idx, &signer)
}

fn inspect<T>(sor: &Sor, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    f(&repo, &idx)
}

fn current_tree(repo: &Repo, idx: &OpIndex) -> Tree {
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap()
}

fn write_work(sor: &Sor, name: &str, bytes: &[u8]) {
    let path = sor.work().join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn agent_signer(repo: &Repo, device: &Signer, run: [u8; 16]) -> Signer {
    let device_key = match device {
        Signer::Device(key) => key,
        Signer::Agent { .. } => panic!("expected device signer"),
    };
    let key = KeyPair::generate(repo.config().profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:resolve-test".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now,
        expiry: now + 3_600_000,
    };
    let delegation = SignedRecord::sign(&delegation, device_key, repo.config().profile).unwrap();
    publish_delegation(repo, &run, &delegation, device_key.public()).unwrap();
    let delegation_id = delegation.entry_id(repo.config().hash);
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

fn record_agent_run(sor: &Sor, run: [u8; 16], edit: impl FnOnce()) -> String {
    let hex = hex::encode(run);
    with_write_repo(sor, |repo, idx, device| {
        let agent = agent_signer(repo, device, run);
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        record(repo, idx, &agent, op_type::RUN_START, &view, &[], None).unwrap();
        edit();
        scan::snapshot(repo, idx, &agent).unwrap();
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        record(repo, idx, &agent, op_type::RUN_END, &view, &[], None).unwrap();
    });
    hex
}

fn root_entry_kind(sor: &Sor, name: &[u8]) -> Option<EntryKind> {
    inspect(sor, |repo, idx| {
        current_tree(repo, idx).get(name).map(|e| e.kind)
    })
}

fn op_count(sor: &Sor) -> usize {
    inspect(sor, |_, idx| idx.ops().len())
}

fn working_tree_id(sor: &Sor) -> ObjectId {
    inspect(sor, |repo, idx| {
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        change.tree
    })
}

#[test]
fn binary_conflict_list_extract_take_current_undo_and_verify() {
    let sor = Sor::new("resolve-binary");
    init_repo(&sor);
    write_work(&sor, "blob.bin", b"\x00before");
    write_work(&sor, "clean.txt", b"unchanged\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&sor, [0x11; 16], || {
        write_work(&sor, "blob.bin", b"\x00after");
    });

    write_work(&sor, "blob.bin", b"\x00current");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));
    let undo_out = text(&undo.stdout);
    assert!(undo_out.contains("ord resolve"), "{undo_out}");
    assert!(
        !undo_out.contains("conflict files written; edit them"),
        "{undo_out}"
    );
    assert_eq!(
        fs::read(sor.work().join("blob.bin")).unwrap(),
        b"\x00current"
    );

    // `ord status` shows conflict kind, side kinds, and `ord resolve` hint.
    let status = sor.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let status_out = text(&status.stdout);
    assert!(
        status_out.contains("blob.bin (binary; current: file, after: file, before: file)"),
        "{status_out}"
    );
    assert!(status_out.contains("ord resolve"), "{status_out}");

    // `ord resolve --list` displays conflict kind and side sizes.
    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("blob.bin [binary]"), "{list_out}");
    assert!(list_out.contains("current: file (8 bytes)"), "{list_out}");
    assert!(list_out.contains("after:   file (6 bytes)"), "{list_out}");
    assert!(list_out.contains("before:  file (7 bytes)"), "{list_out}");

    // `ord resolve --extract` writes exact binary bytes without changing repo state.
    let ops_before = op_count(&sor);
    let tree_before = working_tree_id(&sor);
    let out_dir = TestDir::new("resolve-extract-bin");
    let extract_path = out_dir.path().join("extracted-before.bin");
    let extract = sor.run([
        "resolve",
        "--extract",
        extract_path.to_str().unwrap(),
        "--side",
        "before",
        "blob.bin",
    ]);
    assert_eq!(extract.status.code(), Some(0), "{}", text(&extract.stderr));
    assert_eq!(fs::read(&extract_path).unwrap(), b"\x00before");
    assert_eq!(op_count(&sor), ops_before);
    assert_eq!(working_tree_id(&sor), tree_before);

    // Refusing non-conflicted path lists currently conflicted paths.
    let bad = sor.run(["resolve", "--take", "current", "clean.txt"]);
    assert_eq!(bad.status.code(), Some(1));
    let bad_err = text(&bad.stderr);
    assert!(bad_err.contains("clean.txt is not conflicted"), "{bad_err}");
    assert!(bad_err.contains("blob.bin"), "{bad_err}");

    // `ord resolve blob.bin --take current` clears EntryKind::Conflict and ConflictWritten
    // without altering disk bytes.
    let take = sor.run(["resolve", "blob.bin", "--take", "current"]);
    assert_eq!(take.status.code(), Some(0), "{}", text(&take.stderr));
    assert_eq!(
        fs::read(sor.work().join("blob.bin")).unwrap(),
        b"\x00current"
    );
    assert_eq!(root_entry_kind(&sor, b"blob.bin"), Some(EntryKind::File));
    inspect(&sor, |repo, _| {
        let state = WcState::load(repo).unwrap();
        assert!(matches!(
            state.records.get(b"blob.bin".as_slice()).map(|r| &r.state),
            Some(PathState::Normal(_))
        ));
    });

    // `ord verify` passes with zero errors.
    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));

    // `ord undo` immediately restores the prior EntryKind::Conflict state.
    let undo_res = sor.run(["undo"]);
    assert_eq!(
        undo_res.status.code(),
        Some(0),
        "{}",
        text(&undo_res.stderr)
    );
    assert_eq!(
        root_entry_kind(&sor, b"blob.bin"),
        Some(EntryKind::Conflict)
    );
    inspect(&sor, |repo, _| {
        let state = WcState::load(repo).unwrap();
        assert!(matches!(
            state.records.get(b"blob.bin".as_slice()).map(|r| &r.state),
            Some(PathState::ConflictWritten { .. })
        ));
    });

    // Taking `before` writes the before bytes and passes `ord verify`.
    let take_before = sor.run(["resolve", "--take", "before", "blob.bin"]);
    assert_eq!(
        take_before.status.code(),
        Some(0),
        "{}",
        text(&take_before.stderr)
    );
    assert_eq!(
        fs::read(sor.work().join("blob.bin")).unwrap(),
        b"\x00before"
    );
    let verify2 = sor.run(["verify"]);
    assert_eq!(verify2.status.code(), Some(0), "{}", text(&verify2.stderr));
}

#[test]
fn absent_binary_conflict_mark_resolved_and_unblocks_undo_run() {
    let sor = Sor::new("resolve-absent");
    init_repo(&sor);
    write_work(&sor, "gone.bin", b"\x00v1");
    write_work(&sor, "other.txt", b"initial\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run1_hex = record_agent_run(&sor, [0x22; 16], || {
        write_work(&sor, "gone.bin", b"\x00v2");
    });

    // Delete `gone.bin` so `current` is absent.
    fs::remove_file(sor.work().join("gone.bin")).unwrap();
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run2_hex = record_agent_run(&sor, [0x33; 16], || {
        write_work(&sor, "other.txt", b"agent2\n");
    });

    let undo1 = sor.run(["undo", "--run", &run1_hex, "--yes"]);
    assert_eq!(undo1.status.code(), Some(0), "{}", text(&undo1.stderr));
    let undo1_out = text(&undo1.stdout);
    assert!(undo1_out.contains("ord resolve"), "{undo1_out}");
    assert!(!sor.work().join("gone.bin").exists());
    assert_eq!(
        root_entry_kind(&sor, b"gone.bin"),
        Some(EntryKind::Conflict)
    );

    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("gone.bin [absent]"), "{list_out}");
    assert!(list_out.contains("current: absent"), "{list_out}");

    // Extracting an absent side returns a clear error.
    let out_dir = TestDir::new("resolve-extract-absent");
    let extract_absent = sor.run([
        "resolve",
        "--extract",
        out_dir.path().join("nope").to_str().unwrap(),
        "--side",
        "current",
        "gone.bin",
    ]);
    assert_eq!(extract_absent.status.code(), Some(1));
    assert!(text(&extract_absent.stderr).contains("absent"));

    // `--mark-resolved` keeps the path absent and removes ConflictWritten.
    let mark = sor.run(["resolve", "--mark-resolved", "gone.bin"]);
    assert_eq!(mark.status.code(), Some(0), "{}", text(&mark.stderr));
    assert!(!sor.work().join("gone.bin").exists());
    assert_eq!(root_entry_kind(&sor, b"gone.bin"), None);
    inspect(&sor, |repo, _| {
        let state = WcState::load(repo).unwrap();
        assert!(!state.records.contains_key(b"gone.bin".as_slice()));
    });

    // `ord undo` restores the absent conflict; `--take current` clears it again.
    let undo_mark = sor.run(["undo"]);
    assert_eq!(
        undo_mark.status.code(),
        Some(0),
        "{}",
        text(&undo_mark.stderr)
    );
    assert_eq!(
        root_entry_kind(&sor, b"gone.bin"),
        Some(EntryKind::Conflict)
    );

    let take = sor.run(["resolve", "--take", "current", "gone.bin"]);
    assert_eq!(take.status.code(), Some(0), "{}", text(&take.stderr));
    assert_eq!(root_entry_kind(&sor, b"gone.bin"), None);

    // Subsequent `ord undo --run` succeeds cleanly after resolution.
    let undo2 = sor.run(["undo", "--run", &run2_hex, "--yes"]);
    assert_eq!(undo2.status.code(), Some(0), "{}", text(&undo2.stderr));
    assert_eq!(
        fs::read(sor.work().join("other.txt")).unwrap(),
        b"initial\n"
    );

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn directory_conflict_inspect_extract_take_and_undo() {
    let sor = Sor::new("resolve-dir");
    init_repo(&sor);
    write_work(&sor, "item", b"before file\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&sor, [0x44; 16], || {
        fs::remove_file(sor.work().join("item")).unwrap();
        write_work(&sor, "item/a.txt", b"agent dir\n");
    });

    write_work(&sor, "item/a.txt", b"device dir\n");
    write_work(&sor, "item/sub/b.txt", b"nested\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));
    assert!(text(&undo.stdout).contains("ord resolve"));
    assert_eq!(root_entry_kind(&sor, b"item"), Some(EntryKind::Conflict));

    let status = sor.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let status_out = text(&status.stdout);
    assert!(
        status_out.contains("item (directory; current: directory, after: directory, before: file)"),
        "{status_out}"
    );

    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("item [directory]"), "{list_out}");
    assert!(
        list_out.contains("current: directory (2 entries)"),
        "{list_out}"
    );
    assert!(
        list_out.contains("after:   directory (1 entry)"),
        "{list_out}"
    );
    assert!(list_out.contains("before:  file (12 bytes)"), "{list_out}");

    // Extract directory side to a temp path without changing repo state.
    let tree_before = working_tree_id(&sor);
    let out_dir = TestDir::new("resolve-extract-dir");
    let extract_dir = out_dir.path().join("extracted-dir");
    let extract = sor.run([
        "resolve",
        "--extract",
        extract_dir.to_str().unwrap(),
        "--side",
        "current",
        "item",
    ]);
    assert_eq!(extract.status.code(), Some(0), "{}", text(&extract.stderr));
    assert_eq!(
        fs::read(extract_dir.join("a.txt")).unwrap(),
        b"device dir\n"
    );
    assert_eq!(
        fs::read(extract_dir.join("sub/b.txt")).unwrap(),
        b"nested\n"
    );
    assert_eq!(working_tree_id(&sor), tree_before);

    // Take `current` expands the directory Tree into the working copy.
    let take_cur = sor.run(["resolve", "--take", "current", "item"]);
    assert_eq!(
        take_cur.status.code(),
        Some(0),
        "{}",
        text(&take_cur.stderr)
    );
    assert_eq!(
        fs::read(sor.work().join("item/a.txt")).unwrap(),
        b"device dir\n"
    );
    assert_eq!(
        fs::read(sor.work().join("item/sub/b.txt")).unwrap(),
        b"nested\n"
    );
    assert_eq!(root_entry_kind(&sor, b"item"), Some(EntryKind::Directory));

    // `ord undo` restores the directory conflict, then `--take before` restores the file.
    let undo_take = sor.run(["undo"]);
    assert_eq!(
        undo_take.status.code(),
        Some(0),
        "{}",
        text(&undo_take.stderr)
    );
    assert_eq!(root_entry_kind(&sor, b"item"), Some(EntryKind::Conflict));

    let take_before = sor.run(["resolve", "--take", "before", "item"]);
    assert_eq!(
        take_before.status.code(),
        Some(0),
        "{}",
        text(&take_before.stderr)
    );
    assert_eq!(fs::read(sor.work().join("item")).unwrap(), b"before file\n");
    assert_eq!(root_entry_kind(&sor, b"item"), Some(EntryKind::File));

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn resolve_list_reports_no_conflicts_when_clean() {
    let sor = Sor::new("resolve-clean");
    init_repo(&sor);
    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    assert_eq!(text(&list.stdout), "no conflicts\n");
}

#[test]
fn resolve_refuses_while_colocated_git_operation_is_in_progress_without_force() {
    let sor = Sor::new("resolve-git-in-progress");
    crate::cli_git_colocate::ok(crate::cli_git_colocate::sor_command(&sor, &["init"]));
    write_work(&sor, "blob.bin", b"\x00before");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&sor, [0x55; 16], || {
        write_work(&sor, "blob.bin", b"\x00after");
    });
    write_work(&sor, "blob.bin", b"\x00current");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    // Simulate a colocated Git merge in progress.
    fs::write(
        sor.work().join(".git/MERGE_HEAD"),
        b"0123456789012345678901234567890123456789\n",
    )
    .unwrap();

    let refused = sor.run(["resolve", "--take", "current", "blob.bin"]);
    assert_eq!(refused.status.code(), Some(1));
    let err = text(&refused.stderr);
    assert!(err.contains("Git merge is in progress"), "{err}");
    assert!(err.contains("--force"), "{err}");

    // `--force` allows resolving during an in-progress Git operation.
    let forced = sor.run(["resolve", "--force", "--take", "current", "blob.bin"]);
    assert_eq!(forced.status.code(), Some(0), "{}", text(&forced.stderr));
    assert_eq!(root_entry_kind(&sor, b"blob.bin"), Some(EntryKind::File));
}

#[cfg(unix)]
#[test]
fn symlink_conflict_inspect_extract_and_take() {
    use std::os::unix::fs::symlink;

    let sor = Sor::new("resolve-symlink");
    init_repo(&sor);
    symlink("target-before", sor.work().join("link")).unwrap();
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&sor, [0x66; 16], || {
        fs::remove_file(sor.work().join("link")).unwrap();
        symlink("target-after", sor.work().join("link")).unwrap();
    });
    fs::remove_file(sor.work().join("link")).unwrap();
    symlink("target-current", sor.work().join("link")).unwrap();
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("link [text]"), "{list_out}");
    assert!(
        list_out.contains("current: symlink (14 bytes)"),
        "{list_out}"
    );
    assert!(
        list_out.contains("after:   symlink (12 bytes)"),
        "{list_out}"
    );
    assert!(
        list_out.contains("before:  symlink (13 bytes)"),
        "{list_out}"
    );

    let out_dir = TestDir::new("resolve-extract-link");
    let extract_link = out_dir.path().join("extracted-link");
    let extract = sor.run([
        "resolve",
        "--extract",
        extract_link.to_str().unwrap(),
        "--side",
        "before",
        "link",
    ]);
    assert_eq!(extract.status.code(), Some(0), "{}", text(&extract.stderr));
    assert_eq!(
        fs::read_link(&extract_link).unwrap().to_str().unwrap(),
        "target-before"
    );

    let take = sor.run(["resolve", "--take", "before", "link"]);
    assert_eq!(take.status.code(), Some(0), "{}", text(&take.stderr));
    assert_eq!(
        fs::read_link(sor.work().join("link"))
            .unwrap()
            .to_str()
            .unwrap(),
        "target-before"
    );
    assert_eq!(root_entry_kind(&sor, b"link"), Some(EntryKind::Symlink));

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn resolve_extract_rejects_file_side_onto_existing_symlink() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let sor = Sor::new("resolve-extract-file-symlink");
    init_repo(&sor);
    write_work(&sor, "script.sh", b"#!/bin/sh\necho before\n");
    fs::set_permissions(
        sor.work().join("script.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&sor, [0x71; 16], || {
        write_work(&sor, "script.sh", b"#!/bin/sh\necho after\n");
    });

    write_work(&sor, "script.sh", b"#!/bin/sh\necho current\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let outside = TestDir::new("resolve-extract-file-outside");
    let canary = outside.path().join("canary.txt");
    fs::write(&canary, b"ORIGINAL_SAFE_CONTENT").unwrap();
    fs::set_permissions(&canary, fs::Permissions::from_mode(0o644)).unwrap();

    let out_dir = TestDir::new("resolve-extract-file-dest");
    let dest_link = out_dir.path().join("target-link");
    symlink(&canary, &dest_link).unwrap();

    let extract = sor.run([
        "resolve",
        "--extract",
        dest_link.to_str().unwrap(),
        "--side",
        "before",
        "script.sh",
    ]);
    assert_eq!(extract.status.code(), Some(1));
    assert!(
        text(&extract.stderr).contains("symlink"),
        "{}",
        text(&extract.stderr)
    );
    assert_eq!(fs::read(&canary).unwrap(), b"ORIGINAL_SAFE_CONTENT");
    assert_eq!(
        fs::symlink_metadata(&canary).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert!(fs::symlink_metadata(&dest_link)
        .unwrap()
        .file_type()
        .is_symlink());
}

#[cfg(unix)]
#[test]
fn resolve_extract_rejects_directory_side_when_dest_root_is_symlink() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let outside = TestDir::new("resolve-extract-dir-root-outside");
    let canary = outside.path().join("canary.txt");
    fs::write(&canary, b"ORIGINAL_SAFE_CONTENT").unwrap();
    fs::set_permissions(&canary, fs::Permissions::from_mode(0o644)).unwrap();

    let sor = Sor::new("resolve-extract-dir-root-symlink");
    init_repo(&sor);
    write_work(&sor, "pkg/sub/canary.txt", b"OVERWRITTEN_BY_BEFORE");
    fs::set_permissions(
        sor.work().join("pkg/sub/canary.txt"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    // Agent replaces directory `pkg/sub` with a symlink pointing to `outside`.
    let run_hex = record_agent_run(&sor, [0x72; 16], || {
        fs::remove_dir_all(sor.work().join("pkg/sub")).unwrap();
        symlink(outside.path(), sor.work().join("pkg/sub")).unwrap();
    });

    // User replaces `pkg/sub` with a regular file so undoing the agent run creates a conflict.
    fs::remove_file(sor.work().join("pkg/sub")).unwrap();
    write_work(&sor, "pkg/sub", b"current file\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let extract_dest = sor.work().join("extract_dest");
    let sub_dest = extract_dest.join("sub");

    // Step 1: Extracting `after` creates symlink `extract_dest/sub -> outside`.
    let extract_after = sor.run([
        "resolve",
        "--extract",
        sub_dest.to_str().unwrap(),
        "--side",
        "after",
        "pkg/sub",
    ]);
    assert_eq!(
        extract_after.status.code(),
        Some(0),
        "{}",
        text(&extract_after.stderr)
    );
    assert!(fs::symlink_metadata(&sub_dest)
        .unwrap()
        .file_type()
        .is_symlink());

    // Step 2: Extracting directory `before` onto `extract_dest/sub` must fail.
    let extract_before = sor.run([
        "resolve",
        "--extract",
        sub_dest.to_str().unwrap(),
        "--side",
        "before",
        "pkg/sub",
    ]);
    assert_eq!(extract_before.status.code(), Some(1));
    assert!(
        text(&extract_before.stderr).contains("symlink"),
        "{}",
        text(&extract_before.stderr)
    );
    assert_eq!(fs::read(&canary).unwrap(), b"ORIGINAL_SAFE_CONTENT");
    assert_eq!(
        fs::symlink_metadata(&canary).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // Trailing slash on a symlink destination must also be rejected.
    let with_trailing_slash = format!("{}/", sub_dest.display());
    let extract_trailing = sor.run([
        "resolve",
        "--extract",
        &with_trailing_slash,
        "--side",
        "before",
        "pkg/sub",
    ]);
    assert_eq!(extract_trailing.status.code(), Some(1));
    assert!(
        text(&extract_trailing.stderr).contains("symlink"),
        "{}",
        text(&extract_trailing.stderr)
    );
    assert_eq!(fs::read(&canary).unwrap(), b"ORIGINAL_SAFE_CONTENT");
    assert_eq!(
        fs::symlink_metadata(&canary).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[cfg(unix)]
#[test]
fn resolve_extract_rejects_intermediate_symlink_inside_dest_directory() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let sor = Sor::new("resolve-extract-nested-symlink");
    init_repo(&sor);
    write_work(&sor, "item", b"before file\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&sor, [0x73; 16], || {
        fs::remove_file(sor.work().join("item")).unwrap();
        write_work(&sor, "item/nested/canary.txt", b"agent dir\n");
    });

    write_work(&sor, "item/nested/canary.txt", b"OVERWRITTEN");
    fs::set_permissions(
        sor.work().join("item/nested/canary.txt"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let outside = TestDir::new("resolve-extract-nested-outside");
    let canary = outside.path().join("canary.txt");
    fs::write(&canary, b"ORIGINAL_SAFE_CONTENT").unwrap();
    fs::set_permissions(&canary, fs::Permissions::from_mode(0o644)).unwrap();

    // Destination root is a real directory, but intermediate `nested` is a symlink.
    let out_dir = TestDir::new("resolve-extract-nested-dest");
    let extract_root = out_dir.path().join("extracted");
    fs::create_dir_all(&extract_root).unwrap();
    symlink(outside.path(), extract_root.join("nested")).unwrap();

    let extract = sor.run([
        "resolve",
        "--extract",
        extract_root.to_str().unwrap(),
        "--side",
        "current",
        "item",
    ]);
    assert_eq!(extract.status.code(), Some(1));
    assert!(
        text(&extract.stderr).contains("symlink"),
        "{}",
        text(&extract.stderr)
    );
    assert_eq!(fs::read(&canary).unwrap(), b"ORIGINAL_SAFE_CONTENT");
    assert_eq!(
        fs::symlink_metadata(&canary).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[cfg(unix)]
#[test]
fn resolve_extract_symlink_side_rejects_symlink_ancestor_but_replaces_leaf_symlink() {
    use std::os::unix::fs::symlink;

    let sor = Sor::new("resolve-extract-symlink-parent");
    init_repo(&sor);
    symlink("target-before", sor.work().join("link")).unwrap();
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&sor, [0x74; 16], || {
        fs::remove_file(sor.work().join("link")).unwrap();
        symlink("target-after", sor.work().join("link")).unwrap();
    });
    fs::remove_file(sor.work().join("link")).unwrap();
    symlink("target-current", sor.work().join("link")).unwrap();
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let outside = TestDir::new("resolve-extract-symlink-outside");
    let out_dir = TestDir::new("resolve-extract-symlink-dest");
    let parent_link = out_dir.path().join("parent-link");
    symlink(outside.path(), &parent_link).unwrap();

    // Symlink in ancestor directory must be rejected.
    let bad_dest = parent_link.join("new-link");
    let bad = sor.run([
        "resolve",
        "--extract",
        bad_dest.to_str().unwrap(),
        "--side",
        "before",
        "link",
    ]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(
        text(&bad.stderr).contains("symlink"),
        "{}",
        text(&bad.stderr)
    );
    assert!(!outside.path().join("new-link").exists());

    // Extracting a symlink side directly onto an existing symlink at the leaf
    // replaces the leaf symlink without following it.
    let leaf_link = out_dir.path().join("existing-leaf-link");
    symlink(outside.path(), &leaf_link).unwrap();
    let ok = sor.run([
        "resolve",
        "--extract",
        leaf_link.to_str().unwrap(),
        "--side",
        "before",
        "link",
    ]);
    assert_eq!(ok.status.code(), Some(0), "{}", text(&ok.stderr));
    assert_eq!(
        fs::read_link(&leaf_link).unwrap().to_str().unwrap(),
        "target-before"
    );
    assert!(outside.path().exists());
}

fn create_two_text_conflicts(sor: &Sor) {
    init_repo(sor);
    write_work(sor, "a.txt", b"top\nbefore a\nbottom\n");
    write_work(sor, "b.txt", b"top\nbefore b\nbottom\n");
    with_write_repo(sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(sor, [0x91; 16], || {
        write_work(sor, "a.txt", b"top\nafter a\nbottom\n");
        write_work(sor, "b.txt", b"top\nafter b\nbottom\n");
    });
    write_work(sor, "a.txt", b"top\ncurrent a\nbottom\n");
    write_work(sor, "b.txt", b"top\ncurrent b\nbottom\n");
    with_write_repo(sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));
    assert_eq!(root_entry_kind(sor, b"a.txt"), Some(EntryKind::Conflict));
    assert_eq!(root_entry_kind(sor, b"b.txt"), Some(EntryKind::Conflict));
}

#[test]
fn resolve_all_takes_side_and_marks_resolved_and_rejects_explicit_paths() {
    let sor = Sor::new("resolve-all-batch");
    create_two_text_conflicts(&sor);

    // Combining --all with an explicit path must be rejected.
    let bad = sor.run(["resolve", "--take", "current", "--all", "a.txt"]);
    assert_ne!(bad.status.code(), Some(0));

    // `--take before --all` resolves both conflicted paths in one command.
    let take_all = sor.run(["resolve", "--take", "before", "--all"]);
    assert_eq!(
        take_all.status.code(),
        Some(0),
        "{}",
        text(&take_all.stderr)
    );
    assert_eq!(
        fs::read(sor.work().join("a.txt")).unwrap(),
        b"top\nbefore a\nbottom\n"
    );
    assert_eq!(
        fs::read(sor.work().join("b.txt")).unwrap(),
        b"top\nbefore b\nbottom\n"
    );
    assert_eq!(root_entry_kind(&sor, b"a.txt"), Some(EntryKind::File));
    assert_eq!(root_entry_kind(&sor, b"b.txt"), Some(EntryKind::File));

    // `--all` when no conflicts remain returns an error.
    let empty_all = sor.run(["resolve", "--take", "current", "--all"]);
    assert_eq!(empty_all.status.code(), Some(1));
    assert!(
        text(&empty_all.stderr).contains("no conflicted paths"),
        "{}",
        text(&empty_all.stderr)
    );

    // Undo restores both conflicts, then `--mark-resolved --all` resolves both from disk.
    let undo_res = sor.run(["undo"]);
    assert_eq!(
        undo_res.status.code(),
        Some(0),
        "{}",
        text(&undo_res.stderr)
    );
    write_work(&sor, "a.txt", b"manual a\n");
    write_work(&sor, "b.txt", b"manual b\n");
    let mark_all = sor.run(["resolve", "--mark-resolved", "--all"]);
    assert_eq!(
        mark_all.status.code(),
        Some(0),
        "{}",
        text(&mark_all.stderr)
    );
    assert_eq!(fs::read(sor.work().join("a.txt")).unwrap(), b"manual a\n");
    assert_eq!(fs::read(sor.work().join("b.txt")).unwrap(), b"manual b\n");
    assert_eq!(root_entry_kind(&sor, b"a.txt"), Some(EntryKind::File));
    assert_eq!(root_entry_kind(&sor, b"b.txt"), Some(EntryKind::File));

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn resolve_tool_launches_custom_mergetool_records_result_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;

    let sor = Sor::new("resolve-tool-success");
    create_two_text_conflicts(&sor);

    let tool_dir = TestDir::new("resolve-tool-script");
    let record_file = tool_dir.path().join("seen_tmpdir.txt");
    let script = tool_dir.path().join("fake-merge.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nset -e\nbase=\"$1\"\ncurrent=\"$2\"\nother=\"$3\"\noutput=\"$4\"\n\
             test -f \"$base\" && test -f \"$current\" && test -f \"$other\" && test -f \"$output\"\n\
             dirname \"$output\" > '{}'\n\
             printf 'merged-by-tool\\n' > \"$output\"\n",
            record_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let template = format!("{} $BASE $LOCAL $REMOTE $MERGED", script.display());
    let out = sor
        .command(["resolve", "--tool", "custom", "a.txt"])
        .env("ORD_MERGETOOL", &template)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        fs::read(sor.work().join("a.txt")).unwrap(),
        b"merged-by-tool\n"
    );
    assert_eq!(root_entry_kind(&sor, b"a.txt"), Some(EntryKind::File));
    assert_eq!(root_entry_kind(&sor, b"b.txt"), Some(EntryKind::Conflict));

    // Verify temporary merge directory was cleaned up.
    let tmp_dir = fs::read_to_string(&record_file).unwrap();
    assert!(
        !std::path::Path::new(tmp_dir.trim()).exists(),
        "temp dir still exists: {tmp_dir}"
    );

    // `--tool custom --all` resolves remaining conflict `b.txt`.
    let out_all = sor
        .command(["resolve", "--tool", "custom", "--all"])
        .env("ORD_MERGETOOL", &template)
        .output()
        .unwrap();
    assert_eq!(out_all.status.code(), Some(0), "{}", text(&out_all.stderr));
    assert_eq!(
        fs::read(sor.work().join("b.txt")).unwrap(),
        b"merged-by-tool\n"
    );
    assert_eq!(root_entry_kind(&sor, b"b.txt"), Some(EntryKind::File));

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn resolve_tool_aborts_on_nonzero_exit_or_remaining_markers_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;

    let sor = Sor::new("resolve-tool-failure");
    create_two_text_conflicts(&sor);
    let orig_a = fs::read(sor.work().join("a.txt")).unwrap();

    let tool_dir = TestDir::new("resolve-tool-fail-scripts");
    let record_fail = tool_dir.path().join("fail_tmpdir.txt");
    let fail_script = tool_dir.path().join("fail-merge.sh");
    fs::write(
        &fail_script,
        format!(
            "#!/bin/sh\ndirname \"$4\" > '{}'\nprintf 'partial\\n' > \"$4\"\nexit 1\n",
            record_fail.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fail_script, fs::Permissions::from_mode(0o755)).unwrap();

    // Non-zero exit must leave conflict intact and clean up temp dir.
    let fail_tpl = format!("{} $BASE $LOCAL $REMOTE $MERGED", fail_script.display());
    let out_fail = sor
        .command(["resolve", "--tool", "custom", "a.txt"])
        .env("ORD_MERGETOOL", &fail_tpl)
        .output()
        .unwrap();
    assert_eq!(out_fail.status.code(), Some(1));
    assert!(
        text(&out_fail.stderr).contains("exit status 1"),
        "{}",
        text(&out_fail.stderr)
    );
    assert_eq!(root_entry_kind(&sor, b"a.txt"), Some(EntryKind::Conflict));
    assert_eq!(fs::read(sor.work().join("a.txt")).unwrap(), orig_a);
    let tmp_dir = fs::read_to_string(&record_fail).unwrap();
    assert!(
        !std::path::Path::new(tmp_dir.trim()).exists(),
        "temp dir not cleaned up on failure: {tmp_dir}"
    );

    // Exit 0 without removing conflict markers must abort and clean up temp dir.
    let record_markers = tool_dir.path().join("markers_tmpdir.txt");
    let noop_script = tool_dir.path().join("noop-merge.sh");
    fs::write(
        &noop_script,
        format!(
            "#!/bin/sh\ndirname \"$4\" > '{}'\nexit 0\n",
            record_markers.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&noop_script, fs::Permissions::from_mode(0o755)).unwrap();

    let noop_tpl = format!("{} $BASE $LOCAL $REMOTE $MERGED", noop_script.display());
    let out_markers = sor
        .command(["resolve", "--tool", "custom", "a.txt"])
        .env("ORD_MERGETOOL", &noop_tpl)
        .output()
        .unwrap();
    assert_eq!(out_markers.status.code(), Some(1));
    assert!(
        text(&out_markers.stderr).contains("unresolved conflict markers"),
        "{}",
        text(&out_markers.stderr)
    );
    assert_eq!(root_entry_kind(&sor, b"a.txt"), Some(EntryKind::Conflict));
    let tmp_dir2 = fs::read_to_string(&record_markers).unwrap();
    assert!(
        !std::path::Path::new(tmp_dir2.trim()).exists(),
        "temp dir not cleaned up on remaining markers: {tmp_dir2}"
    );
}

#[test]
fn resolve_tool_rejects_non_text_conflicts_with_actionable_error() {
    let sor = Sor::new("resolve-tool-nontext");
    init_repo(&sor);
    write_work(&sor, "blob.bin", b"\x00before");
    write_work(&sor, "gone.bin", b"\x00v1");
    write_work(&sor, "item", b"before file\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&sor, [0x92; 16], || {
        write_work(&sor, "blob.bin", b"\x00after");
        write_work(&sor, "gone.bin", b"\x00v2");
        fs::remove_file(sor.work().join("item")).unwrap();
        write_work(&sor, "item/a.txt", b"agent dir\n");
    });
    write_work(&sor, "blob.bin", b"\x00current");
    fs::remove_file(sor.work().join("gone.bin")).unwrap();
    write_work(&sor, "item/a.txt", b"device dir\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    for (path, expected_kind) in [
        ("blob.bin", "binary"),
        ("gone.bin", "absent"),
        ("item", "directory"),
    ] {
        let out = sor.run(["resolve", "--tool", "vimdiff", path]);
        assert_eq!(out.status.code(), Some(1), "path={path}");
        let err = text(&out.stderr);
        assert!(err.contains(expected_kind), "path={path}: {err}");
        assert!(err.contains("--take"), "path={path}: {err}");
        assert!(err.contains("--extract"), "path={path}: {err}");
    }
}
