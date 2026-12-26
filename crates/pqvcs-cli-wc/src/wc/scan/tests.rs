use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::history::Tree;

use super::*;
#[cfg(unix)]
use crate::wc::test_support::blob;
use crate::wc::test_support::{root, setup, snap_report as snap, write};
#[cfg(unix)]
use crate::wc::tree::build_tree;
use crate::wc::tree::flatten;
use pqvcs_cli_core::ops::test_support::Fixture;

fn snap_with(f: &mut Fixture, include: &[&str]) -> SnapshotReport {
    let include: Vec<Vec<u8>> = include.iter().map(|p| p.as_bytes().to_vec()).collect();
    snapshot_with(&f.repo, &mut f.idx, &f.device, &include).unwrap()
}

fn state(f: &Fixture) -> WcState {
    WcState::load(&f.repo).unwrap()
}

/// The Working_Copy_Change's Tree: path to kind and content (the target's
/// rendered ID for directories and conflicts).
fn tree(f: &Fixture) -> BTreeMap<String, (EntryKind, Vec<u8>)> {
    let store = f.repo.store();
    let (_, change) = current_change(f);
    let root = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten(
        store,
        &root,
        &mut flat,
        Some(&mut Vec::new()),
        EmptyDirs::Omit,
    )
    .unwrap();
    flat.into_iter()
        .map(|(p, e)| {
            let content = match e.kind {
                EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => {
                    e.target.render().into_bytes()
                }
                _ => read_file(store, &e.target).unwrap(),
            };
            (String::from_utf8(p).unwrap(), (e.kind, content))
        })
        .collect()
}

const DEFAULT_CAP: u64 = pqvcs_cli_core::repo::DEFAULT_MAX_NEW_FILE_SIZE;

fn current_change(f: &Fixture) -> (ObjectId, Change) {
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&store.get(&view.working_copy).unwrap()).unwrap();
    (view.working_copy, change)
}

fn file(content: &str) -> (EntryKind, Vec<u8>) {
    (EntryKind::File, content.as_bytes().to_vec())
}

#[cfg(unix)]
fn set_tree(f: &mut Fixture, entries: &[(&str, Entry)]) {
    let store = f.repo.store();
    let map: BTreeMap<Vec<u8>, Entry> = entries
        .iter()
        .map(|(p, e)| (p.as_bytes().to_vec(), e.clone()))
        .collect();
    let tree = build_tree(store, &map).unwrap();
    let (old, change) = current_change(f);
    let change = Change {
        tree,
        predecessors: vec![old],
        ..change
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        &[rev],
        None,
    )
    .unwrap();
}

#[test]
fn exact_include_does_not_pull_in_case_clash_sibling() {
    let f = setup();
    let big = vec![7u8; (DEFAULT_CAP + 1) as usize];
    write(&f, "Big.bin", &big);
    write(&f, "big.bin", &big);
    // Only case-sensitive filesystems hold both files at once.
    let entries = list_dir(&root(&f)).unwrap();
    let has_both = entries
        .iter()
        .any(|e| e.name.as_deref() == Some(b"Big.bin"))
        && entries
            .iter()
            .any(|e| e.name.as_deref() == Some(b"big.bin"));
    if !has_both {
        return;
    }
    let Fixture {
        _dir,
        repo,
        idx,
        device,
    } = f;
    let root_path = repo.root().to_path_buf();
    drop(repo);
    let config_path = root_path.join(".ord/config");
    let text = fs::read_to_string(&config_path).unwrap();
    fs::write(
        &config_path,
        text.replace("case_insensitive = false", "case_insensitive = true"),
    )
    .unwrap();
    let repo = Repo::open(&root_path, pqvcs_cli_core::repo::LockMode::Write).unwrap();
    let mut f = Fixture {
        _dir,
        repo,
        idx,
        device,
    };

    let r = snap_with(&mut f, &["Big.bin"]);
    assert_eq!(r.too_large, [(b"big.bin".to_vec(), DEFAULT_CAP + 1)]);
    let t = tree(&f);
    assert!(t.contains_key("Big.bin"));
    assert!(!t.contains_key("big.bin"));
}

#[test]
fn resolve_include_path_does_not_traverse_directory_symlinks() {
    let f = setup();
    let target = root(&f).join("Target");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("Secret.bin"), b"x").unwrap();
    let link = root(&f).join("Link");
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&target, &link).is_ok();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_dir(&target, &link).is_ok();
    if !linked {
        return;
    }
    // Must not follow `Link` to discover `Secret.bin`.
    assert_eq!(
        resolve_include_path(
            &root(&f),
            b"link/secret.bin",
            NameFolding {
                case: true,
                normalization: crate::wc::portable::Normalization::None,
            }
        ),
        b"link/secret.bin"
    );
}

#[test]
fn resolve_include_path_uses_name_folding_for_ntfs_apfs_and_hfsx() {
    use crate::wc::portable::Normalization;

    const NTFS: NameFolding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    const APFS: NameFolding = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    const HFSX: NameFolding = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };

    let f = setup();
    let nfc_dir = "Caf\u{00e9}";
    let nfc_file = "Caf\u{00e9}/R\u{00e9}sum\u{00e9}.txt";
    write(&f, nfc_file, b"ok");
    // Verify the exact directory/file spelling written by the host OS.
    let disk_path = resolve_include_path(&root(&f), nfc_file.as_bytes(), APFS);
    assert!(
        !disk_path.is_empty(),
        "expected on-disk entry for {nfc_dir}"
    );

    let nfd_lower = "cafe\u{0301}/re\u{0301}sume\u{0301}.txt".as_bytes();
    let nfd_same_case = "Cafe\u{0301}/Re\u{0301}sume\u{0301}.txt".as_bytes();

    // APFS folds both case and canonical Unicode normalization.
    assert_eq!(resolve_include_path(&root(&f), nfd_lower, APFS), disk_path);
    // HFSX folds HFS+ normalization while remaining case-sensitive.
    assert_eq!(
        resolve_include_path(&root(&f), nfd_same_case, HFSX),
        disk_path
    );
    assert_eq!(resolve_include_path(&root(&f), nfd_lower, HFSX), nfd_lower);
    // NTFS folds case only (no Unicode normalization).
    assert_eq!(
        resolve_include_path(
            &root(&f),
            "CAF\u{00c9}/R\u{00c9}SUM\u{00c9}.TXT".as_bytes(),
            NTFS
        ),
        disk_path
    );
}

#[test]
fn folded_skip_paths_match_case_and_normalization_variants_without_duplicates() {
    use crate::wc::portable::Normalization;

    const NTFS: NameFolding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    const APFS: NameFolding = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    const HFSX: NameFolding = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };

    // Direct folded_path_key + skip-table invariants across NTFS, APFS, HFSX.
    assert_eq!(
        folded_path_key(NTFS, b"Sparse/File.txt"),
        folded_path_key(NTFS, b"sparse/file.txt")
    );
    assert_ne!(
        folded_path_key(NTFS, "Caf\u{00e9}/a.txt".as_bytes()),
        folded_path_key(NTFS, "Cafe\u{0301}/a.txt".as_bytes())
    );
    assert_eq!(
        folded_path_key(APFS, "Caf\u{00e9}/File.txt".as_bytes()),
        folded_path_key(APFS, "cafe\u{0301}/file.txt".as_bytes())
    );
    assert_eq!(
        folded_path_key(HFSX, "Caf\u{00e9}/File.txt".as_bytes()),
        folded_path_key(HFSX, "Cafe\u{0301}/File.txt".as_bytes())
    );
    assert_ne!(
        folded_path_key(HFSX, "Caf\u{00e9}/File.txt".as_bytes()),
        folded_path_key(HFSX, "cafe\u{0301}/file.txt".as_bytes())
    );

    // End-to-end sparse checkout scan: a sparse skip-worktree entry `Sparse/Hidden.txt`
    // with a differently-cased file `sparse/hidden.txt` on disk must be skipped during
    // `walk` under NTFS NameFolding and preserved once during `add_back` (no duplicates).
    let mut f = setup();
    write(&f, "Sparse/Hidden.txt", b"original");
    write(&f, "visible.txt", b"shown");
    assert!(snap(&mut f).warnings.is_empty());

    // Reopen fixture with NTFS NameFolding enabled.
    let Fixture {
        _dir,
        repo,
        idx,
        device,
    } = f;
    let root_path = repo.root().to_path_buf();
    drop(repo);
    let config_path = root_path.join(".ord/config");
    let text = fs::read_to_string(&config_path).unwrap();
    fs::write(
        &config_path,
        text.replace("case_insensitive = false", "case_insensitive = true"),
    )
    .unwrap();
    let repo = Repo::open(&root_path, pqvcs_cli_core::repo::LockMode::Write).unwrap();
    let mut f = Fixture {
        _dir,
        repo,
        idx,
        device,
    };

    // Remove the original on-disk file and create a differently-cased file.
    let _ = fs::remove_file(root(&f).join("Sparse/Hidden.txt"));
    let _ = fs::remove_dir(root(&f).join("Sparse"));
    write(&f, "sparse/hidden.txt", b"stale wrong-case on disk");

    let rules = GitWcRules {
        symlinks_as_files: cfg!(windows),
        sparse: vec![b"Sparse/Hidden.txt".to_vec()],
        ..GitWcRules::default()
    };
    let (report, _) =
        snapshot_with_rules(&f.repo, &mut f.idx, &f.device, &[], &[], rules, None).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let scanned = tree(&f);
    assert!(scanned.contains_key("Sparse/Hidden.txt"), "{scanned:?}");
    assert!(
        !scanned.contains_key("sparse/hidden.txt"),
        "sparse skip-worktree path must not produce a duplicate case-colliding entry: {scanned:?}"
    );
    assert_eq!(scanned.len(), 2, "{scanned:?}");
}

#[test]
fn helpers() {
    assert!(under(b"a/b", b"a"));
    assert!(under(b"a", b"a"));
    assert!(!under(b"ab", b"a"));
    assert!(under(b"x", b""));
    assert_eq!(ancestors(b"a/b/c").collect::<Vec<_>>(), [&b"a"[..], b"a/b"]);
    let mut m = BTreeMap::new();
    for k in ["a", "a.b", "a/x", "a/y/z", "a0", "b"] {
        m.insert(k.as_bytes().to_vec(), ());
    }
    let mut got = keys_under(&m, b"a");
    got.sort();
    assert_eq!(got, [b"a".to_vec(), b"a/x".to_vec(), b"a/y/z".to_vec()]);
}

#[test]
fn clean_snapshot_skips_noop_wc_state_save_and_upgrades_freshness() {
    let mut f = setup();
    write(&f, "a.txt", b"hello");
    // Set mtime 10s in the past so SystemClock.now() is past FAST_PATH_MARGIN_NS,
    // and let ctime settle past FINGERPRINT_FAST_PATH_MARGIN_NS.
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    fs::OpenOptions::new()
        .write(true)
        .open(root(&f).join("a.txt"))
        .unwrap()
        .set_modified(past)
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));

    // First snapshot: creates wc-state and records the file.
    let report = snap(&mut f);
    assert!(report.op.is_some());
    let saved = state(&f);
    let rec = saved.records.get(&b"a.txt"[..]).unwrap().clone();
    assert!(saved.is_fresh(&rec, rec.size, rec.mtime_ns, rec.fingerprint));

    // Clean second snapshot: wc-state exists, records match, already fresh -> skip save.
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    let report = snap(&mut f);
    assert!(report.op.is_none());
    let flushes = pqvcs_cli_core::repo::dir_flush_log::take();
    assert!(
        flushes.is_empty(),
        "expected no dir flushes on clean no-op snapshot, got {flushes:?}"
    );
    assert_eq!(state(&f), saved);

    // Simulate a wc-state written right at the file's mtime (not yet fresh).
    let mut stale_written = saved.clone();
    stale_written.written_ms = rec.mtime_ns / 1_000_000;
    assert!(!stale_written.is_fresh(&rec, rec.size, rec.mtime_ns, rec.fingerprint));
    stale_written.save(&f.repo).unwrap();

    // Snapshot now sees the record newly satisfy WcState::is_fresh -> saves wc-state
    // without a separate directory flush (rebuildable cache; oplog owns durability).
    let report = snap(&mut f);
    assert!(report.op.is_none());
    let upgraded = state(&f);
    assert!(upgraded.written_ms > stale_written.written_ms);
    assert!(upgraded.is_fresh(&rec, rec.size, rec.mtime_ns, rec.fingerprint));

    // Missing wc-state on disk must still be written even with no tree change.
    fs::remove_file(crate::wc::state::path(&f.repo)).unwrap();
    let report = snap(&mut f);
    assert!(report.op.is_none());
    assert!(crate::wc::state::path(&f.repo).exists());
}

#[test]
fn incremental_edit_and_freshness_flip_append_journal_without_base_rewrite() {
    let mut f = setup();
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    for i in 0..60usize {
        let name = format!("f{i:03}.txt");
        write(&f, &name, format!("content-{i}").as_bytes());
        fs::OpenOptions::new()
            .write(true)
            .open(root(&f).join(&name))
            .unwrap()
            .set_modified(past)
            .unwrap();
    }

    // First snapshot writes the base `.ord/wc-state` with no journal.
    let report = snap(&mut f);
    assert!(report.op.is_some());
    let base_path = crate::wc::state::path(&f.repo);
    let jpath = crate::wc::state::journal_path(&f.repo);
    assert!(base_path.exists());
    assert!(!jpath.exists());
    let base_bytes = fs::read(&base_path).unwrap();

    // 1-file edit appends a small delta frame to `.ord/wc-state.journal` with
    // zero full `.ord/wc-state` rewrites.
    write(&f, "f000.txt", b"edited-content-0");
    let report = snap(&mut f);
    assert!(report.op.is_some());
    assert_eq!(
        fs::read(&base_path).unwrap(),
        base_bytes,
        "1-file edit must not rewrite base wc-state"
    );
    assert!(jpath.exists(), "1-file edit must create journal");
    let jlen_after_edit = fs::metadata(&jpath).unwrap().len();
    assert!(
        jlen_after_edit < 512,
        "1-file edit journal should be small, got {jlen_after_edit}"
    );

    // Ensure f000.txt is not yet fresh in the journal (on Unix with sub-second
    // timestamps, the 1 ms fingerprint fast-path margin can already be
    // satisfied by the time the edit snapshot finishes). Rewind the journal's
    // written_ms to right at f000.txt's mtime via a timestamp-only delta frame
    // so the next scan genuinely flips freshness without rewriting the base.
    let mut after_edit = state(&f);
    let rec = after_edit.records.get(&b"f000.txt"[..]).unwrap().clone();
    let stale_ms = rec.mtime_ns / 1_000_000;
    after_edit.written_ms = stale_ms;
    assert!(!after_edit.is_fresh(&rec, rec.size, rec.mtime_ns, rec.fingerprint));
    after_edit
        .save_with_delta(
            &f.repo,
            Some(&crate::wc::state::WcStateDelta::TimestampOnly {
                written_ms: stale_ms,
            }),
        )
        .unwrap();
    let jlen_before_flip = fs::metadata(&jpath).unwrap().len();
    assert_eq!(
        jlen_before_flip,
        jlen_after_edit + 17,
        "stale timestamp-only frame must be 17 bytes"
    );

    // Wait past FAST_PATH_MARGIN_NS (2s) and run a clean scan: must append a
    // 17-byte timestamp-only delta frame with zero base rewrites and zero
    // `.ord` directory flushes (journal already exists).
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    let report = snap(&mut f);
    assert!(report.op.is_none());
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes);
    assert!(
        pqvcs_cli_core::repo::dir_flush_log::take().is_empty(),
        "timestamp-only append to existing journal must not flush .ord"
    );
    let jlen_after_flip = fs::metadata(&jpath).unwrap().len();
    assert_eq!(
        jlen_after_flip,
        jlen_before_flip + 17,
        "timestamp-only frame must be 17 bytes"
    );

    // Subsequent clean scan performs zero disk writes and zero dir flushes.
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    let report = snap(&mut f);
    assert!(report.op.is_none());
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());
    assert_eq!(fs::metadata(&jpath).unwrap().len(), jlen_after_flip);
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes);
}

#[test]
fn clean_and_incremental_scans_avoid_redundant_tree_puts() {
    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        puts: std::cell::RefCell<Vec<Vec<u8>>>,
    }
    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.puts.borrow_mut().push(encoded.to_vec());
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let mut f = setup();
    for d1 in 0..4u8 {
        for d2 in 0..4u8 {
            write(&f, &format!("d{d1}/s{d2}/a.txt"), &[d1, d2, 1]);
            write(&f, &format!("d{d1}/s{d2}/b.txt"), &[d1, d2, 2]);
        }
    }
    snap(&mut f);
    let mut state = WcState::load(&f.repo).unwrap();
    state.written_ms = state.written_ms.saturating_add(5_000);
    state.save(&f.repo).unwrap();

    // Clean scan performs zero object-store puts.
    let clean_counter = CountingStore {
        inner: f.repo.store(),
        puts: std::cell::RefCell::new(Vec::new()),
    };
    let clean =
        scan_revision_with_store(&f.repo, &f.idx, &[], &clean_counter, GitWcRules::default())
            .unwrap();
    assert!(clean.changed.is_none());
    assert_eq!(
        clean_counter.puts.borrow().len(),
        0,
        "clean scan must perform zero puts"
    );

    // Single-file incremental edit writes only O(depth) Tree objects (root + d1 + d1/s2 = 3).
    write(&f, "d1/s2/a.txt", b"modified-content");
    let dirty_counter = CountingStore {
        inner: f.repo.store(),
        puts: std::cell::RefCell::new(Vec::new()),
    };
    let dirty =
        scan_revision_with_store(&f.repo, &f.idx, &[], &dirty_counter, GitWcRules::default())
            .unwrap();
    assert!(dirty.changed.is_some());
    let tree_puts = dirty_counter
        .puts
        .borrow()
        .iter()
        .filter(|bytes| Tree::decode(bytes).is_ok())
        .count();
    assert_eq!(
        tree_puts, 3,
        "single-file depth-2 edit should encode only 3 ancestor trees, got {tree_puts}"
    );
}

#[cfg(unix)]
#[test]
fn execute_only_nested_repository_keeps_tracked_entries_and_warns() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = setup();
    write(&f, "sub/a", b"tracked");
    snap(&mut f);
    write(&f, "sub/a", b"modified inside nested repo");
    fs::create_dir(root(&f).join("sub/.git")).unwrap();
    let sub = root(&f).join("sub");
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o111)).unwrap();
    if fs::read_dir(&sub).is_ok() {
        // Running as root: chmod 0111 does not deny read_dir.
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let r = snap(&mut f);
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(r.op, None);
    assert_eq!(tree(&f)["sub/a"], file("tracked"));
    assert_eq!(
        r.warnings,
        [Warning::NestedRepository {
            path: b"sub".to_vec()
        }]
    );
}

#[test]
fn case_variant_gitignore_follows_filesystem_case_sensitivity() {
    let mut f = setup();
    write(&f, ".GitIgnore", b"*.tmp\n");
    write(&f, "skip.tmp", b"temp");
    write(&f, "keep.txt", b"keep");
    let case_insensitive_fs = fs::symlink_metadata(root(&f).join(".gitignore")).is_ok();
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let t = tree(&f);
    assert!(t.contains_key("keep.txt"));
    if case_insensitive_fs {
        assert!(!t.contains_key("skip.tmp"));
    } else {
        assert!(t.contains_key("skip.tmp"));
    }
}

#[test]
fn ignored_directory_with_tracked_file_ignores_untracked_siblings() {
    let mut f = setup();
    write(&f, "ignored_dir/tracked.txt", b"v1");
    snap(&mut f);
    write(&f, ".gitignore", b"ignored_dir/\n");
    write(&f, "ignored_dir/tracked.txt", b"v2");
    write(&f, "ignored_dir/untracked.txt", b"should stay ignored");
    let r = snap(&mut f);
    assert!(r.op.is_some());
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let t = tree(&f);
    assert_eq!(t["ignored_dir/tracked.txt"], file("v2"));
    assert!(!t.contains_key("ignored_dir/untracked.txt"));
}

#[cfg(unix)]
#[test]
fn symlink_fast_path_respects_racy_margin_and_non_symlink_records() {
    use std::os::unix::fs::symlink;

    let mut f = setup();
    let link_path = root(&f).join("link");
    symlink("real_target", &link_path).unwrap();
    let meta = fs::symlink_metadata(&link_path).unwrap();
    let fake = blob(&f, b"fake_target");
    let mtime = mtime_ns(&meta);
    let mtime_ms = mtime / 1_000_000;
    let make_record = |written_ms: u64, state: PathState| {
        let mut s = WcState::new(written_ms);
        s.records.insert(
            b"link".to_vec(),
            WcRecord {
                state,
                size: meta.len(),
                mtime_ns: mtime,
                fingerprint: None,
            },
        );
        s
    };

    // Under 2 seconds: bypasses fast-path and reads the real link target.
    make_record(
        mtime_ms + 1_000,
        PathState::Normal(Entry {
            kind: EntryKind::Symlink,
            target: fake.clone(),
        }),
    )
    .save(&f.repo)
    .unwrap();
    snap(&mut f);
    assert_eq!(
        tree(&f)["link"],
        (EntryKind::Symlink, b"real_target".to_vec())
    );

    // At 2 seconds or more: trusts the fresh symlink record without reading disk.
    set_tree(&mut f, &[]);
    make_record(
        mtime_ms + 2_001,
        PathState::Normal(Entry {
            kind: EntryKind::Symlink,
            target: fake.clone(),
        }),
    )
    .save(&f.repo)
    .unwrap();
    snap(&mut f);
    assert_eq!(
        tree(&f)["link"],
        (EntryKind::Symlink, b"fake_target".to_vec())
    );
    let s = state(&f);
    assert!(matches!(
        &s.records[&b"link"[..]].state,
        PathState::Normal(e) if e.kind == EntryKind::Symlink && e.target == fake
    ));

    // Symlink replacing a regular file record must bypass the symlink fast-path.
    set_tree(&mut f, &[]);
    make_record(
        mtime_ms + 2_001,
        PathState::Normal(Entry {
            kind: EntryKind::File,
            target: fake.clone(),
        }),
    )
    .save(&f.repo)
    .unwrap();
    snap(&mut f);
    assert_eq!(
        tree(&f)["link"],
        (EntryKind::Symlink, b"real_target".to_vec())
    );

    // Non-normal record (SymlinkAsFile) must bypass the symlink fast-path.
    set_tree(&mut f, &[]);
    make_record(mtime_ms + 2_001, PathState::SymlinkAsFile { target: fake })
        .save(&f.repo)
        .unwrap();
    snap(&mut f);
    assert_eq!(
        tree(&f)["link"],
        (EntryKind::Symlink, b"real_target".to_vec())
    );
}

mod batch;

#[test]
fn add_excludes_uses_pre_resolved_excludes_and_falls_back_when_unset() {
    let make_colocated = || {
        let f = setup();
        let root = root(&f);
        write(&f, ".ord/git/config", b"format = 1\n");
        fs::create_dir_all(root.join(".git").join("info")).unwrap();
        write(&f, ".git/info/exclude", b"*.frominfo\n");

        let cfg_excludes = root.join(".git").join("cfg-excludes");
        fs::write(&cfg_excludes, b"*.fromcfg\n").unwrap();
        let cfg_path = cfg_excludes.display().to_string().replace('\\', "/");
        write(
            &f,
            ".git/config",
            format!("[core]\n\texcludesFile = {cfg_path}\n").as_bytes(),
        );

        let cached_excludes = root.join(".git").join("cached-excludes");
        fs::write(&cached_excludes, b"*.fromcache\n").unwrap();

        write(&f, "a.fromcfg", b"1");
        write(&f, "b.fromcache", b"2");
        write(&f, "c.frominfo", b"3");
        write(&f, "d.keep", b"4");
        (
            f,
            cached_excludes,
            root.join(".git").join("info").join("exclude"),
        )
    };

    // 1. Pre-resolved `Some([ExcludesFile, InfoExclude])`: skips `.git/config`,
    //    applies `cached_excludes` and `.git/info/exclude`.
    let (mut f, cached_excludes, info_exclude) = make_colocated();
    let rules_cached = GitWcRules {
        excludes: Some(vec![
            (ExcludeSource::ExcludesFile, cached_excludes),
            (ExcludeSource::InfoExclude, info_exclude),
        ]),
        ..GitWcRules::default()
    };
    let (report, _) =
        snapshot_with_rules(&f.repo, &mut f.idx, &f.device, &[], &[], rules_cached, None).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let t = tree(&f);
    assert!(
        t.contains_key("a.fromcfg"),
        "cached excludes must skip .git/config"
    );
    assert!(
        !t.contains_key("b.fromcache"),
        "cached excludes file must be applied"
    );
    assert!(
        !t.contains_key("c.frominfo"),
        ".git/info/exclude must still be applied"
    );
    assert!(t.contains_key("d.keep"));

    // 2. Pre-resolved `Some([InfoExclude])` (e.g. `core.excludesFile = ""`):
    //    skips `.git/config` and applies only `.git/info/exclude`.
    let (mut f, _, info_exclude) = make_colocated();
    let rules_disabled = GitWcRules {
        excludes: Some(vec![(ExcludeSource::InfoExclude, info_exclude)]),
        ..GitWcRules::default()
    };
    let (report, _) = snapshot_with_rules(
        &f.repo,
        &mut f.idx,
        &f.device,
        &[],
        &[],
        rules_disabled,
        None,
    )
    .unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let t = tree(&f);
    assert!(
        t.contains_key("a.fromcfg"),
        "disabled cached excludes must skip .git/config"
    );
    assert!(t.contains_key("b.fromcache"));
    assert!(!t.contains_key("c.frominfo"));
    assert!(t.contains_key("d.keep"));

    // 3. Default `GitWcRules` (`excludes: None`): falls back to reading
    //    `.git/config` via `git_excludes`.
    let (mut f, _, _) = make_colocated();
    let (report, _) = snapshot_with_rules(
        &f.repo,
        &mut f.idx,
        &f.device,
        &[],
        &[],
        GitWcRules::default(),
        None,
    )
    .unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let t = tree(&f);
    assert!(
        !t.contains_key("a.fromcfg"),
        "fallback must read core.excludesFile from .git/config"
    );
    assert!(t.contains_key("b.fromcache"));
    assert!(!t.contains_key("c.frominfo"));
    assert!(t.contains_key("d.keep"));
}

mod dirent_and_allocs;

#[test]
fn scan_honors_pre_resolved_excludes_file_from_git_wc_rules() {
    let mut f = setup();
    let custom_ignore = f.repo.dir().join("custom-global-ignore");
    fs::write(&custom_ignore, b"*.secret\n").unwrap();
    write(&f, "keep.txt", b"visible");
    write(&f, "hidden.secret", b"ignored");

    // Non-colocated repo: git_excludes() would return None, so ignoring
    // `hidden.secret` proves scan.rs used GitWcRules.excludes directly.
    let rules = GitWcRules {
        excludes: Some(vec![(ExcludeSource::ExcludesFile, custom_ignore)]),
        ..GitWcRules::default()
    };
    let (report, _) =
        snapshot_with_rules(&f.repo, &mut f.idx, &f.device, &[], &[], rules, None).unwrap();
    assert!(report.op.is_some());
    let entries = tree(&f);
    assert!(entries.contains_key("keep.txt"));
    assert!(
        !entries.contains_key("hidden.secret"),
        "scan should honor ExcludeSource::ExcludesFile passed via GitWcRules"
    );
}

#[cfg(unix)]
#[test]
fn subsecond_fingerprint_avoids_rehash_within_one_second_and_verifies_wc_state() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = setup();
    write(&f, "large.bin", &vec![b'x'; 256 * 1024]);
    let meta = fs::symlink_metadata(root(&f).join("large.bin")).unwrap();
    let has_subsec = !crate::wc::state::mtime_ns(&meta).is_multiple_of(1_000_000_000);
    if !has_subsec {
        return;
    }

    // Let the file's mtime/ctime settle past the 1 ms fingerprint margin (well inside 2s).
    std::thread::sleep(std::time::Duration::from_millis(5));
    reset_file_open_count();
    let report = snap(&mut f);
    assert!(report.op.is_some());
    assert_eq!(file_open_count(), 1);

    // Immediate clean scan (< 1s): must not open/re-hash or rewrite wc-state.
    let saved = state(&f);
    reset_file_open_count();
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    let report = snap(&mut f);
    assert!(report.op.is_none());
    assert_eq!(
        file_open_count(),
        0,
        "sub-second fingerprint fast path must not re-open unchanged files"
    );
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());
    assert_eq!(state(&f), saved);

    // Fast stat verifier succeeds on unchanged working copy.
    assert!(verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());

    // Detects added unignored file.
    write(&f, "extra.txt", b"new");
    assert!(!verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());
    fs::remove_file(root(&f).join("extra.txt")).unwrap();
    assert!(verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());

    // Detects mode change (`chmod +x`).
    fs::set_permissions(
        root(&f).join("large.bin"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(!verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());

    // Detects deleted file.
    fs::remove_file(root(&f).join("large.bin")).unwrap();
    assert!(!verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());
}

#[test]
fn scan_honors_ignore_case_from_git_wc_rules() {
    let mut f = setup();
    write(&f, ".gitignore", b".env\nbuild/\n*.log\n!KEEP.LOG\n");
    write(&f, ".ENV", b"secret");
    write(&f, "Build/out.txt", b"artifact");
    write(&f, "app.LOG", b"log");
    write(&f, "keep.log", b"kept");
    write(&f, "src/lib.rs", b"code");

    // With `ignore_case: true`, mixed-case `.ENV`, `Build/out.txt`, and `app.LOG`
    // are ignored while `keep.log` is re-included by `!KEEP.LOG`.
    let rules_ci = GitWcRules {
        ignore_case: true,
        ..GitWcRules::default()
    };
    let (report, _) =
        snapshot_with_rules(&f.repo, &mut f.idx, &f.device, &[], &[], rules_ci, None).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let entries = tree(&f);
    assert!(!entries.contains_key(".ENV"));
    assert!(!entries.contains_key("Build/out.txt"));
    assert!(!entries.contains_key("app.LOG"));
    assert!(entries.contains_key("keep.log"));
    assert!(entries.contains_key("src/lib.rs"));

    // With `ignore_case: false`, those mixed-case paths are tracked.
    let mut f_cs = setup();
    write(&f_cs, ".gitignore", b".env\nbuild/\n*.log\n!KEEP.LOG\n");
    write(&f_cs, ".ENV", b"secret");
    write(&f_cs, "Build/out.txt", b"artifact");
    write(&f_cs, "app.LOG", b"log");
    write(&f_cs, "keep.log", b"kept");

    let rules_cs = GitWcRules {
        ignore_case: false,
        ..GitWcRules::default()
    };
    let (report, _) = snapshot_with_rules(
        &f_cs.repo,
        &mut f_cs.idx,
        &f_cs.device,
        &[],
        &[],
        rules_cs,
        None,
    )
    .unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let entries_cs = tree(&f_cs);
    assert!(entries_cs.contains_key(".ENV"));
    assert!(entries_cs.contains_key("Build/out.txt"));
    assert!(entries_cs.contains_key("app.LOG"));
    assert!(!entries_cs.contains_key("keep.log"));
}

#[test]
fn path_scope_prunes_walk_honors_gitignore_and_preserves_unscoped_entries() {
    let mut f = setup();
    write(&f, ".gitignore", b"*.ignored\n");
    write(&f, "d0/.gitignore", b"local.tmp\n");
    write(&f, "d0/s0/target.txt", b"v1");
    write(&f, "d0/s1/sibling.txt", b"s1-v1");
    write(&f, "d1/other.txt", b"d1-v1");
    let _ = snap(&mut f);

    // Modify files both inside and outside `d0/s0/target.txt`, plus add ignored
    // files under `d0/s0/`.
    write(&f, "d0/s0/target.txt", b"v2");
    write(&f, "d0/s0/skip.ignored", b"root-ignored");
    write(&f, "d0/s0/local.tmp", b"ancestor-ignored");
    write(&f, "d0/s1/sibling.txt", b"s1-modified-out-of-scope");
    fs::remove_file(root(&f).join("d1/other.txt")).unwrap();
    write(&f, "d1/new_unscoped.txt", b"unscoped-new");

    // Scope to `d0/s0` and verify only files inside `d0/s0` are opened.
    reset_file_open_count();
    let overlay = crate::wc::overlay::ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let scan = scan_revision_with_store_scoped(
        &f.repo,
        &f.idx,
        &[],
        &[b"d0/s0".to_vec()],
        &overlay,
        GitWcRules::default(),
    )
    .unwrap();
    // Only `d0/s0/target.txt` was opened (not `d0/s1/sibling.txt` or `d1/new_unscoped.txt`).
    assert_eq!(file_open_count(), 1);
    let snapshot_tree = scan.snapshot_tree.expect("snapshot tree");
    // Scoped target reflects the live edit.
    assert_eq!(
        read_file(
            &overlay,
            &snapshot_tree.entries[b"d0/s0/target.txt".as_slice()].target
        )
        .unwrap(),
        b"v2"
    );
    // Ancestor `.gitignore` rules are honored inside the scoped directory.
    assert!(!snapshot_tree
        .entries
        .contains_key(b"d0/s0/skip.ignored".as_slice()));
    assert!(!snapshot_tree
        .entries
        .contains_key(b"d0/s0/local.tmp".as_slice()));
    // Non-scoped tracked entries stay untouched from `old` even when modified/deleted on disk.
    assert_eq!(
        read_file(
            &overlay,
            &snapshot_tree.entries[b"d0/s1/sibling.txt".as_slice()].target
        )
        .unwrap(),
        b"s1-v1"
    );
    assert_eq!(
        read_file(
            &overlay,
            &snapshot_tree.entries[b"d1/other.txt".as_slice()].target
        )
        .unwrap(),
        b"d1-v1"
    );
    assert!(!snapshot_tree
        .entries
        .contains_key(b"d1/new_unscoped.txt".as_slice()));
}

#[test]
fn path_scope_respects_case_insensitive_name_folding_and_max_new_file_size() {
    let mut f = setup();
    let mut cfg = f.repo.config().clone();
    cfg.case_insensitive = true;
    cfg.max_new_file_size = 16;
    f.repo.write_config(cfg).unwrap();

    write(&f, "Src/App.txt", b"old");
    write(&f, "Other/Keep.txt", b"keep");
    let _ = snap(&mut f);

    write(&f, "Src/App.txt", b"updated");
    write(&f, "Src/BigNew.bin", &[9u8; 64]);
    write(&f, "Other/Keep.txt", b"modified-outside-scope");

    let overlay = crate::wc::overlay::ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    // Pass lowercase `src` scope to match `Src/` under case-insensitive folding.
    let scan = scan_revision_with_store_scoped(
        &f.repo,
        &f.idx,
        &[],
        &[b"src".to_vec()],
        &overlay,
        GitWcRules::default(),
    )
    .unwrap();
    let snapshot_tree = scan.snapshot_tree.expect("snapshot tree");
    assert_eq!(
        read_file(
            &overlay,
            &snapshot_tree.entries[b"Src/App.txt".as_slice()].target
        )
        .unwrap(),
        b"updated"
    );
    // `path_scope` does not bypass `max_new_file_size`.
    assert!(!snapshot_tree
        .entries
        .contains_key(b"Src/BigNew.bin".as_slice()));
    assert_eq!(scan.report.too_large.len(), 1);
    assert_eq!(scan.report.too_large[0].0, b"Src/BigNew.bin");
    // Unscoped `Other/Keep.txt` remains at its persisted value.
    assert_eq!(
        read_file(
            &overlay,
            &snapshot_tree.entries[b"Other/Keep.txt".as_slice()].target
        )
        .unwrap(),
        b"keep"
    );
}
