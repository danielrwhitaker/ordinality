use std::collections::BTreeMap;
use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};

use super::*;
use crate::wc::state::{reason, PathState, WcRecord, WcState};
use crate::wc::test_support::{blob, root, setup, write};
use crate::wc::tree::build_tree;

fn run_scan(f: &Fixture, retain_snapshot_tree: bool) -> RevisionScan {
    scan_revision_with_store_and_rules_inner(
        &f.repo,
        &f.idx,
        &[],
        &[],
        f.repo.store(),
        None,
        GitWcRules::default(),
        None,
        true,
        retain_snapshot_tree,
    )
    .unwrap()
}

fn file_entry(f: &Fixture, bytes: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: blob(f, bytes),
    }
}

fn set_tree_entries(f: &mut Fixture, entries: &[(&str, Entry)]) {
    let store = f.repo.store();
    let map: BTreeMap<Vec<u8>, Entry> = entries
        .iter()
        .map(|(p, e)| (p.as_bytes().to_vec(), e.clone()))
        .collect();
    let tree_id = build_tree(store, &map).unwrap();
    let (old_id, change) = current_change(f);
    let change = Change {
        tree: tree_id,
        predecessors: vec![old_id],
        ..change
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    pqvcs_cli_core::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        pqvcs_kernel::record::op_type::SNAPSHOT,
        &view,
        &[rev],
        None,
    )
    .unwrap();
}

#[test]
fn clean_single_edit_and_deletion_with_snapshot_tree_retention() {
    let mut f = setup();
    write(&f, "a.txt", b"alpha");
    write(&f, "dir/b.txt", b"beta");
    write(&f, "dir/c.txt", b"gamma");
    snap(&mut f);

    // Clean run with retain_snapshot_tree = false drops snapshot_tree.
    let clean_no_retain = run_scan(&f, false);
    assert!(clean_no_retain.changed.is_none());
    assert!(clean_no_retain.snapshot_tree.is_none());

    // Clean run with retain_snapshot_tree = true keeps the flattened tree.
    let clean_retain = run_scan(&f, true);
    assert!(clean_retain.changed.is_none());
    let retained = clean_retain
        .snapshot_tree
        .as_ref()
        .expect("retain_snapshot_tree = true should retain SnapshotTreeState");
    assert_eq!(retained.entries.len(), 3);
    assert!(retained.entries.contains_key(b"a.txt".as_slice()));
    assert!(retained.entries.contains_key(b"dir/b.txt".as_slice()));
    assert!(retained.entries.contains_key(b"dir/c.txt".as_slice()));

    // Single-file edit: delta applies cleanly and snapshot_tree reflects edit.
    write(&f, "dir/b.txt", b"beta-v2");
    let edit_scan = run_scan(&f, true);
    assert!(edit_scan.changed.is_some());
    let retained_edit = edit_scan.snapshot_tree.as_ref().unwrap();
    assert_eq!(retained_edit.entries.len(), 3);
    assert_ne!(
        retained_edit.entries.get(b"dir/b.txt".as_slice()),
        retained.entries.get(b"dir/b.txt".as_slice())
    );
    assert_eq!(
        retained_edit.entries.get(b"a.txt".as_slice()),
        retained.entries.get(b"a.txt".as_slice())
    );

    // Persist the edit, then delete a file and verify delta-only deletion.
    snap(&mut f);
    assert_eq!(tree(&f).get("dir/b.txt"), Some(&file("beta-v2")));

    fs::remove_file(root(&f).join("dir/c.txt")).unwrap();
    let del_scan = run_scan(&f, true);
    assert!(del_scan.changed.is_some());
    let retained_del = del_scan.snapshot_tree.as_ref().unwrap();
    assert_eq!(retained_del.entries.len(), 2);
    assert!(!retained_del.entries.contains_key(b"dir/c.txt".as_slice()));
    snap(&mut f);
    assert!(!tree(&f).contains_key("dir/c.txt"));
    assert_eq!(tree(&f).get("a.txt"), Some(&file("alpha")));
    assert_eq!(tree(&f).get("dir/b.txt"), Some(&file("beta-v2")));
}

#[test]
fn file_to_dir_and_dir_to_file_replacements() {
    let mut f = setup();
    write(&f, "node", b"as-file");
    write(&f, "keep.txt", b"stable");
    snap(&mut f);
    assert_eq!(tree(&f).get("node"), Some(&file("as-file")));

    // File -> directory replacement.
    fs::remove_file(root(&f).join("node")).unwrap();
    write(&f, "node/child1", b"c1");
    write(&f, "node/sub/child2", b"c2");
    let to_dir = run_scan(&f, true);
    assert!(to_dir.changed.is_some());
    let retained = to_dir.snapshot_tree.as_ref().unwrap();
    assert!(!retained.entries.contains_key(b"node".as_slice()));
    assert!(retained.entries.contains_key(b"node/child1".as_slice()));
    assert!(retained.entries.contains_key(b"node/sub/child2".as_slice()));
    snap(&mut f);
    let t = tree(&f);
    assert!(!t.contains_key("node"));
    assert_eq!(t.get("node/child1"), Some(&file("c1")));
    assert_eq!(t.get("node/sub/child2"), Some(&file("c2")));
    assert_eq!(t.get("keep.txt"), Some(&file("stable")));

    // Directory -> file replacement.
    fs::remove_dir_all(root(&f).join("node")).unwrap();
    write(&f, "node", b"back-to-file");
    let to_file = run_scan(&f, true);
    assert!(to_file.changed.is_some());
    let retained = to_file.snapshot_tree.as_ref().unwrap();
    assert!(retained.entries.contains_key(b"node".as_slice()));
    assert!(!retained.entries.contains_key(b"node/child1".as_slice()));
    assert!(!retained.entries.contains_key(b"node/sub/child2".as_slice()));
    snap(&mut f);
    let t = tree(&f);
    assert_eq!(t.get("node"), Some(&file("back-to-file")));
    assert!(!t.contains_key("node/child1"));
    assert!(!t.contains_key("node/sub/child2"));
    assert_eq!(t.get("keep.txt"), Some(&file("stable")));
}

#[test]
fn opaque_submodule_and_empty_dir_markers_preserved_or_displaced() {
    let mut f = setup();
    let empty_tree_id = f
        .repo
        .store()
        .put(&Tree::new(Vec::new()).unwrap().encode().unwrap())
        .unwrap();
    let sub_target = ObjectId::of_encoded(f.repo.config().hash, b"submodule-commit");
    let sub_entry = Entry {
        kind: EntryKind::Submodule,
        target: sub_target.clone(),
    };
    let empty_dir_entry = Entry {
        kind: EntryKind::Directory,
        target: empty_tree_id,
    };
    let a_entry = file_entry(&f, b"hello");

    set_tree_entries(
        &mut f,
        &[
            ("a.txt", a_entry),
            ("empty_dir", empty_dir_entry.clone()),
            ("sub", sub_entry.clone()),
        ],
    );
    write(&f, "a.txt", b"hello");
    fs::create_dir_all(root(&f).join("empty_dir")).unwrap();
    fs::create_dir_all(root(&f).join("sub")).unwrap();

    // Clean scan preserves both opaque entries without spurious changes.
    let clean = run_scan(&f, true);
    assert!(clean.changed.is_none());
    let retained = clean.snapshot_tree.as_ref().unwrap();
    assert_eq!(retained.entries.get(b"sub".as_slice()), Some(&sub_entry));
    assert_eq!(
        retained.entries.get(b"empty_dir".as_slice()),
        Some(&empty_dir_entry)
    );

    // Creating a file inside empty_dir displaces the empty-directory marker.
    write(&f, "empty_dir/file.txt", b"populated");
    let populated = run_scan(&f, true);
    assert!(populated.changed.is_some());
    let retained = populated.snapshot_tree.as_ref().unwrap();
    assert!(!retained.entries.contains_key(b"empty_dir".as_slice()));
    assert!(retained
        .entries
        .contains_key(b"empty_dir/file.txt".as_slice()));
    assert_eq!(retained.entries.get(b"sub".as_slice()), Some(&sub_entry));
    snap(&mut f);
    assert!(tree(&f).contains_key("empty_dir/file.txt"));
    assert_eq!(
        tree(&f).get("sub"),
        Some(&(EntryKind::Submodule, sub_target.render().into_bytes()))
    );

    // Replacing the submodule directory with a regular file keeps the opaque
    // submodule entry and emits UnmaterializedKept (Requirement 8.9).
    fs::remove_dir_all(root(&f).join("sub")).unwrap();
    write(&f, "sub", b"now-a-file");
    let replaced = run_scan(&f, true);
    assert!(replaced.changed.is_none());
    assert!(
        replaced
            .report
            .warnings
            .contains(&Warning::UnmaterializedKept {
                path: b"sub".to_vec(),
            }),
        "expected UnmaterializedKept for sub, got {:?}",
        replaced.report.warnings
    );
    let retained = replaced.snapshot_tree.as_ref().unwrap();
    assert_eq!(retained.entries.get(b"sub".as_slice()), Some(&sub_entry));
    snap(&mut f);
    assert_eq!(
        tree(&f).get("sub"),
        Some(&(EntryKind::Submodule, sub_target.render().into_bytes()))
    );
}

#[test]
fn pending_and_conflict_written_records_in_delta_only_scan() {
    let mut f = setup();
    let wanted_entry = file_entry(&f, b"wanted-content");
    let pending_disk_id = blob(&f, b"stale-disk-content");
    let conflict_id = ObjectId::of_encoded(f.repo.config().hash, b"conflict-object");
    let conflict_entry = Entry {
        kind: EntryKind::Conflict,
        target: conflict_id.clone(),
    };

    let normal_entry = file_entry(&f, b"ok");
    set_tree_entries(
        &mut f,
        &[
            ("pending_wanted.txt", wanted_entry.clone()),
            ("conflict_unwritten.txt", conflict_entry.clone()),
            ("conflict_written.txt", conflict_entry.clone()),
            ("normal.txt", normal_entry),
        ],
    );
    write(&f, "normal.txt", b"ok");
    let conflict_file_bytes = b"<<<<<<<\nleft\n=======\nright\n>>>>>>>\n";
    write(&f, "conflict_written.txt", conflict_file_bytes);
    let conflict_written_id = blob(&f, conflict_file_bytes);

    let mut wc_state = WcState::new(0);
    wc_state.records.insert(
        b"pending_wanted.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: Some(wanted_entry.clone()),
                disk: pending_disk_id.clone(),
                reason: reason::IN_USE.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    wc_state.records.insert(
        b"pending_none.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: None,
                disk: pending_disk_id,
                reason: reason::IN_USE.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    wc_state.records.insert(
        b"conflict_unwritten.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_id.clone(),
                written: None,
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    wc_state.records.insert(
        b"conflict_written.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_id,
                written: Some(conflict_written_id),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    wc_state.save(&f.repo).unwrap();

    // Missing pending_wanted.txt and conflict_unwritten.txt are added back;
    // untouched conflict_written.txt stays a Conflict; pending_none.txt stays absent.
    let res = run_scan(&f, true);
    assert!(res.changed.is_none());
    let retained = res.snapshot_tree.as_ref().unwrap();
    assert_eq!(
        retained.entries.get(b"pending_wanted.txt".as_slice()),
        Some(&wanted_entry)
    );
    assert!(!retained
        .entries
        .contains_key(b"pending_none.txt".as_slice()));
    assert_eq!(
        retained.entries.get(b"conflict_unwritten.txt".as_slice()),
        Some(&conflict_entry)
    );
    assert_eq!(
        retained.entries.get(b"conflict_written.txt".as_slice()),
        Some(&conflict_entry)
    );

    // Resolving conflict_written.txt on disk replaces the Conflict entry in delta.
    write(&f, "conflict_written.txt", b"resolved\n");
    let resolved_scan = run_scan(&f, true);
    assert!(resolved_scan.changed.is_some());
    let retained = resolved_scan.snapshot_tree.as_ref().unwrap();
    assert_eq!(
        retained
            .entries
            .get(b"conflict_written.txt".as_slice())
            .map(|e| e.kind),
        Some(EntryKind::File)
    );
    snap(&mut f);
    assert_eq!(
        tree(&f).get("conflict_written.txt"),
        Some(&file("resolved\n"))
    );
    assert!(tree(&f).contains_key("pending_wanted.txt"));
    assert!(tree(&f).contains_key("conflict_unwritten.txt"));
}
