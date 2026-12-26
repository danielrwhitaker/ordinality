use super::*;

use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::TreeEntry;
use pqvcs_kernel::store::MemoryStore;

use crate::wc::tree::build_tree;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fresh_dir(label: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = crate::test_tmp::temp_root().join(format!(
        "bisect-materialize-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn put_blob(store: &MemoryStore, data: &[u8]) -> ObjectId {
    store_file(
        store,
        HashAlgorithm::Sha384,
        data,
        &ChunkerParams::default(),
    )
    .unwrap()
}

#[test]
fn safe_join_rejects_aliases_and_unportable_names() {
    let root = Path::new("/tmp/repo");
    for bad in [
        &b""[..],
        b".",
        b"..",
        b"a/../b",
        b".ord/oplog",
        b".git/config",
        b".ORD/config",
        b".GIT/hooks/post-checkout",
        b"sub/.git/config",
        b"sub/.ord/state",
        b"ord~1/file.txt",
        b"GIT~1/hooks/post-checkout",
        b".git./config",
        b".ord /config",
        ".g\u{200c}it/hooks/post-checkout".as_bytes(),
        ".o\u{feff}rd/config".as_bytes(),
        "sub/.g\u{200c}it/config".as_bytes(),
        b"CON",
        b"sub/nul.txt",
        b"COM1/file.txt",
        b"a:b.txt",
        b"a\\b.txt",
        b"foo.",
        b"foo ",
        b"\xff/bad",
    ] {
        let err = safe_join(root, bad).expect_err(&format!(
            "expected safe_join to reject {:?}",
            String::from_utf8_lossy(bad)
        ));
        assert!(
            matches!(err, CliError::Bisect(_)),
            "expected CliError::Bisect for {:?}, got {err:?}",
            String::from_utf8_lossy(bad)
        );
    }

    for ok in [&b"a.txt"[..], b"src/lib.rs", b".gitignore", b"dir/.env"] {
        let joined = safe_join(root, ok).unwrap();
        assert!(joined.abs.starts_with(root));
    }
}

#[test]
fn materialize_tree_full_rejects_hfs_alias_component() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let payload = put_blob(&store, b"#!/bin/sh\necho pwn\n");

    // Build a tree with `.g\u{200c}it/hooks/post-checkout`.
    let hooks_tree = Tree::new(vec![TreeEntry {
        name: b"post-checkout".to_vec(),
        kind: EntryKind::Executable,
        target: payload,
    }])
    .unwrap();
    let hooks_id = store.put(&hooks_tree.encode().unwrap()).unwrap();
    let alias_dir_tree = Tree::new(vec![TreeEntry {
        name: b"hooks".to_vec(),
        kind: EntryKind::Directory,
        target: hooks_id,
    }])
    .unwrap();
    let alias_dir_id = store.put(&alias_dir_tree.encode().unwrap()).unwrap();
    let root_tree = Tree::new(vec![TreeEntry {
        name: ".g\u{200c}it".as_bytes().to_vec(),
        kind: EntryKind::Directory,
        target: alias_dir_id,
    }])
    .unwrap();
    let root_tree_id = store.put(&root_tree.encode().unwrap()).unwrap();

    let target = fresh_dir("hfs-alias");
    let err = materialize_tree_full(&store, &target, &root_tree_id).unwrap_err();
    assert!(matches!(err, CliError::Bisect(_)), "got {err:?}");
    assert!(
        fs::read_dir(&target).unwrap().next().is_none(),
        "target dir must remain untouched"
    );
    let _ = fs::remove_dir_all(&target);
}

#[test]
fn materialize_tree_full_rejects_case_colliding_symlink_and_child() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let outside = fresh_dir("case-outside");
    let target = fresh_dir("case-target");

    let link_blob = put_blob(&store, outside.to_string_lossy().as_bytes());
    let canary_blob = put_blob(&store, b"#!/bin/sh\necho pwn\n");

    let mut flat = BTreeMap::new();
    flat.insert(
        b"Ext".to_vec(),
        Entry {
            kind: EntryKind::Symlink,
            target: link_blob,
        },
    );
    flat.insert(
        b"ext/canary.sh".to_vec(),
        Entry {
            kind: EntryKind::Executable,
            target: canary_blob,
        },
    );
    let tree_id = build_tree(&store, &flat).unwrap();

    let err = materialize_tree_full(&store, &target, &tree_id).unwrap_err();
    assert!(matches!(err, CliError::Bisect(_)), "got {err:?}");
    assert!(
        !outside.join("canary.sh").exists(),
        "outside canary.sh must not be created"
    );

    let _ = fs::remove_dir_all(&outside);
    let _ = fs::remove_dir_all(&target);
}

#[cfg(unix)]
#[test]
fn materialize_tree_diff_refuses_write_and_delete_through_parent_symlink() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let outside = fresh_dir("diff-outside");
    let repo = fresh_dir("diff-repo");
    fs::write(outside.join("victim.txt"), b"keep-me").unwrap();

    let a_good = put_blob(&store, b"good\n");
    let a_bad = put_blob(&store, b"bad\n");
    let canary = put_blob(&store, b"#!/bin/sh\necho pwn\n");
    let victim = put_blob(&store, b"tracked-victim\n");

    let mut tree_without_ext = BTreeMap::new();
    tree_without_ext.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: a_bad,
        },
    );
    let without_id = build_tree(&store, &tree_without_ext).unwrap();

    let mut tree_with_ext = BTreeMap::new();
    tree_with_ext.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: a_good,
        },
    );
    tree_with_ext.insert(
        b"ext_link/canary.sh".to_vec(),
        Entry {
            kind: EntryKind::Executable,
            target: canary,
        },
    );
    tree_with_ext.insert(
        b"ext_link/victim.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: victim,
        },
    );
    let with_id = build_tree(&store, &tree_with_ext).unwrap();

    // Pre-create ignored symlink `repo/ext_link -> outside`.
    std::os::unix::fs::symlink(&outside, repo.join("ext_link")).unwrap();

    // Transitioning to tree_with_ext must refuse to write through ext_link.
    let write_err = materialize_tree_diff(&store, &repo, &without_id, &with_id).unwrap_err();
    assert!(
        matches!(write_err, CliError::Bisect(_)),
        "got {write_err:?}"
    );
    assert!(!outside.join("canary.sh").exists());
    assert_eq!(fs::read(outside.join("victim.txt")).unwrap(), b"keep-me");

    // Transitioning from tree_with_ext to tree_without_ext must refuse to delete through ext_link.
    let del_err = materialize_tree_diff(&store, &repo, &with_id, &without_id).unwrap_err();
    assert!(matches!(del_err, CliError::Bisect(_)), "got {del_err:?}");
    assert_eq!(fs::read(outside.join("victim.txt")).unwrap(), b"keep-me");

    let _ = fs::remove_dir_all(&outside);
    let _ = fs::remove_dir_all(&repo);
}

#[cfg(unix)]
#[test]
fn tracked_leaf_symlinks_and_symlinked_root_anchor_remain_valid() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = fresh_dir("anchor-base");
    let real_root = base.join("real_repo");
    fs::create_dir_all(&real_root).unwrap();
    let symlinked_root = base.join("link_repo");
    std::os::unix::fs::symlink(&real_root, &symlinked_root).unwrap();

    let target_v1 = put_blob(&store, b"target_a.txt");
    let target_v2 = put_blob(&store, b"target_b.txt");
    let file_blob = put_blob(&store, b"hello\n");

    let mut flat1 = BTreeMap::new();
    flat1.insert(
        b"dir/link".to_vec(),
        Entry {
            kind: EntryKind::Symlink,
            target: target_v1,
        },
    );
    flat1.insert(
        b"dir/target_a.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: file_blob.clone(),
        },
    );
    let t1 = build_tree(&store, &flat1).unwrap();

    let mut flat2 = BTreeMap::new();
    flat2.insert(
        b"dir/link".to_vec(),
        Entry {
            kind: EntryKind::Symlink,
            target: target_v2,
        },
    );
    let t2 = build_tree(&store, &flat2).unwrap();

    let empty = build_tree(&store, &BTreeMap::new()).unwrap();

    // Materialize through symlinked_root (simulates /var -> /private/var above root).
    materialize_tree_full(&store, &symlinked_root, &t1).unwrap();
    assert_eq!(
        fs::read_link(symlinked_root.join("dir/link")).unwrap(),
        Path::new("target_a.txt")
    );

    // Update leaf symlink and remove sibling file.
    materialize_tree_diff(&store, &symlinked_root, &t1, &t2).unwrap();
    assert_eq!(
        fs::read_link(symlinked_root.join("dir/link")).unwrap(),
        Path::new("target_b.txt")
    );
    assert!(!symlinked_root.join("dir/target_a.txt").exists());

    // Remove leaf symlink and prune empty parent `dir`.
    materialize_tree_diff(&store, &symlinked_root, &t2, &empty).unwrap();
    assert!(!symlinked_root.join("dir/link").exists());
    assert!(!symlinked_root.join("dir").exists());

    let _ = fs::remove_dir_all(&base);
}
