//! Windows working-copy integration tests (Requirements 9.11, 10.1 to 10.8).
//!
//! The whole module is Windows-only: these tests exercise what NTFS, Win32
//! and Rust's Windows standard library do with names, links, locks and long
//! paths. Linux CI compiles it to nothing.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::common::{join, TestDir};
use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::build_tree;
use pqvcs_cli::wc::checkout::{self, CheckoutReport};
use pqvcs_cli::wc::portable::Problem;
use pqvcs_cli::wc::scan::{snapshot_with, SnapshotReport, Warning};
use pqvcs_cli::wc::state::{Entry, PathState, WcState};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

/// A repository fixture with its init Operation recorded, built only through
/// the merged library API. `ord init` is task 9.1 and is deliberately unused.
struct Fixture {
    _dir: TestDir,
    repo: Repo,
    idx: OpIndex,
    device: Signer,
}

fn fixture(name: &str) -> Fixture {
    let dir = TestDir::new(name);
    let root = dir.path().join("wc");
    fs::create_dir(&root).unwrap();
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());

    let empty = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: empty,
        description: vec![],
        time: 0,
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::INIT,
        &view,
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    Fixture {
        _dir: dir,
        repo,
        idx,
        device,
    }
}

fn root(f: &Fixture) -> PathBuf {
    f.repo.root().to_path_buf()
}

fn write(f: &Fixture, path: &str, bytes: &[u8]) {
    let path = root(f).join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn read(f: &Fixture, path: &str) -> Option<Vec<u8>> {
    fs::read(root(f).join(path)).ok()
}

fn snap(f: &mut Fixture) -> SnapshotReport {
    snapshot_with(&f.repo, &mut f.idx, &f.device, &[]).unwrap()
}

fn blob(f: &Fixture, bytes: &[u8]) -> ObjectId {
    store_file(
        f.repo.store(),
        f.repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn file(f: &Fixture, bytes: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: blob(f, bytes),
    }
}

fn entry(f: &Fixture, kind: EntryKind, bytes: &[u8]) -> Entry {
    Entry {
        kind,
        target: blob(f, bytes),
    }
}

fn flatten_tree(
    store: &dyn ObjectStore,
    tree: &Tree,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) {
    for e in tree.entries() {
        let path = join(prefix, &e.name);
        if e.kind == EntryKind::Directory {
            if let Ok(sub) = Tree::decode(&store.get(&e.target).unwrap()) {
                flatten_tree(store, &sub, &path, out);
                continue;
            }
        }
        out.insert(
            path,
            Entry {
                kind: e.kind,
                target: e.target.clone(),
            },
        );
    }
}

fn flat_tree(store: &dyn ObjectStore, tree: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
    let root = Tree::decode(&store.get(tree).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten_tree(store, &root, b"", &mut flat);
    flat
}

fn put_path(map: &mut BTreeMap<Vec<u8>, Entry>, path: &str, entry: Entry) {
    let path = path.as_bytes().to_vec();
    let below: Vec<Vec<u8>> = map
        .keys()
        .filter(|k| {
            k.strip_prefix(path.as_slice())
                .is_some_and(|rest| rest.first() == Some(&b'/'))
        })
        .cloned()
        .collect();
    for key in below {
        map.remove(&key);
    }
    let ancestors: Vec<Vec<u8>> = path
        .iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i).map(<[u8]>::to_vec))
        .collect();
    for key in ancestors {
        map.remove(&key);
    }
    map.insert(path, entry);
}

fn current_tree(f: &Fixture) -> ObjectId {
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    Change::decode(&store.get(&view.working_copy).unwrap())
        .unwrap()
        .tree
}

fn current_flat(f: &Fixture) -> BTreeMap<Vec<u8>, Entry> {
    flat_tree(f.repo.store(), &current_tree(f))
}

/// What a restore command does before Checkout: the marker, then a restore
/// Operation whose Working_Copy_Change has the target Tree.
fn record_restore(f: &mut Fixture, to: &ObjectId) -> ObjectId {
    let from = current_tree(f);
    checkout::begin(&f.repo, &from, to).unwrap();
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![view.working_copy.clone()],
        tree: to.clone(),
        description: vec![],
        time: 0,
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::RESTORE,
        &view,
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    from
}

fn go(f: &mut Fixture, to: &ObjectId) -> CheckoutReport {
    let from = record_restore(f, to);
    let report = checkout::checkout(&f.repo, &mut f.idx, &f.device, &from, to).unwrap();
    assert!(!checkout::marker_path(&f.repo).exists());
    report
}

fn record_of(f: &Fixture, path: &str) -> Option<PathState> {
    WcState::load(&f.repo)
        .unwrap()
        .records
        .get(path.as_bytes())
        .map(|r| r.state.clone())
}

fn reason_of(f: &Fixture, path: &[u8]) -> Vec<u8> {
    let state = WcState::load(&f.repo).unwrap();
    match state.records.get(path).map(|r| &r.state) {
        Some(PathState::Unmaterialized { reason, .. } | PathState::Pending { reason, .. }) => {
            reason.clone()
        }
        other => panic!("{} has state {other:?}", String::from_utf8_lossy(path)),
    }
}

fn reasons_of(f: &Fixture, paths: &[Vec<u8>]) -> BTreeMap<Vec<u8>, Vec<u8>> {
    paths.iter().map(|p| (p.clone(), reason_of(f, p))).collect()
}

fn problem_reason(problem: Problem) -> Vec<u8> {
    problem.reason().as_bytes().to_vec()
}

fn root_listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != ".sor")
        .collect();
    names.sort();
    names
}

fn encoded_tree_unchecked(entries: &[TreeEntry]) -> Vec<u8> {
    let mut encoder = Encoder::new(DomainTag::TREE);
    encoder.list(entries, |encoder, entry| {
        encoder.bytes(&entry.name);
        encoder.u64(entry.kind.code());
        entry.target.encode_into(encoder);
    });
    encoder.finish().unwrap()
}

/// Writes bytes at their content-addressed object path without ObjectStore's
/// validity check. A crafted tree is malformed input by definition, so the
/// security test has to present one the way disk corruption or another writer
/// could; the checkout itself still runs through the library API.
fn inject_object_unchecked(f: &Fixture, encoded: &[u8]) -> ObjectId {
    let id = ObjectId::of_encoded(f.repo.config().hash, encoded);
    let path = f.repo.store().object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, encoded).unwrap();
    id
}

fn replace_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i..i.saturating_add(2)) == Some(b"\r\n") {
            out.push(b'\n');
            i = i.saturating_add(2);
        } else {
            out.push(bytes[i]);
            i = i.saturating_add(1);
        }
    }
    out
}

fn line_endings_only(before: &[u8], after: &[u8]) -> bool {
    before != after && replace_crlf(before) == replace_crlf(after)
}

#[test]
fn reserved_names_and_bad_characters_are_unmaterialized() {
    let mut f = fixture("windows-names");
    let mut map = BTreeMap::new();
    for (path, bytes) in [
        ("nul.txt", &b"reserved extension"[..]),
        ("aux", b"reserved device"),
        ("a.", b"trailing dot"),
        ("a ", b"trailing space"),
        ("a:b", b"bad character"),
        ("fine", b"written"),
    ] {
        put_path(&mut map, path, file(&f, bytes));
    }
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert_eq!(report.written, vec![b"fine".to_vec()]);
    let mut unmaterialized = report.unmaterialized.clone();
    unmaterialized.sort();
    let got = reasons_of(&f, &unmaterialized);
    let want: BTreeMap<Vec<u8>, Vec<u8>> = [
        (b"a ".to_vec(), problem_reason(Problem::TrailingDotOrSpace)),
        (b"a.".to_vec(), problem_reason(Problem::TrailingDotOrSpace)),
        (b"a:b".to_vec(), problem_reason(Problem::BadCharacter)),
        (b"aux".to_vec(), problem_reason(Problem::ReservedName)),
        (b"nul.txt".to_vec(), problem_reason(Problem::ReservedName)),
    ]
    .into_iter()
    .collect();
    assert_eq!(got, want);
    assert_eq!(root_listing(&root(&f)), ["fine"]);
    assert_eq!(read(&f, "fine").unwrap(), b"written");

    let snapshot = snap(&mut f);
    assert_eq!(snapshot.op, None, "unmaterialized entries stay in the tree");
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_case_clash_on_ntfs_writes_the_first_name_only() {
    let mut f = fixture("case-clash");
    if !f.repo.config().case_insensitive {
        println!("SKIP case clash: this volume is case-sensitive or not NTFS-like");
        return;
    }
    let mut map = BTreeMap::new();
    put_path(&mut map, "README", file(&f, b"upper"));
    put_path(&mut map, "readme", file(&f, b"lower"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert_eq!(report.unmaterialized, vec![b"readme".to_vec()]);
    assert_eq!(reason_of(&f, b"readme"), problem_reason(Problem::CaseClash));
    assert_eq!(read(&f, "README").unwrap(), b"upper");
    assert_eq!(root_listing(&root(&f)), ["README"]);
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);
}

#[test]
fn repository_alias_trees_are_refused_before_anything_is_written() {
    let f = fixture("repository-aliases");
    let target = blob(&f, b"must never be written");
    for (name, child) in [
        (".SOR", "config"),
        ("sor~1", "config"),
        (".git.", "hooks/x"),
        (".ſor", "config"),
        (".gıt", "hooks/x"),
    ] {
        let entry = TreeEntry {
            name: name.as_bytes().to_vec(),
            kind: EntryKind::File,
            target: target.clone(),
        };
        assert!(
            Tree::new(vec![entry.clone()]).is_err(),
            "Tree::new accepted {name}"
        );
        let encoded = encoded_tree_unchecked(&[entry]);
        assert!(
            Tree::decode(&encoded).is_err(),
            "Tree::decode accepted {name}"
        );

        // Present the same crafted bytes as a tree object, with a valid bait
        // file after the alias. Checkout must reject the tree before writing
        // either the aliased child or the bait.
        let mut crafted = fixture("repository-alias-checkout");
        let mut inner = BTreeMap::new();
        put_path(&mut inner, child, file(&crafted, b"evil"));
        let inner = build_tree(crafted.repo.store(), &inner).unwrap();
        let bait = file(&crafted, b"bait");
        let crafted_tree = encoded_tree_unchecked(&[
            TreeEntry {
                name: name.as_bytes().to_vec(),
                kind: EntryKind::Directory,
                target: inner,
            },
            TreeEntry {
                name: b"zz-bait".to_vec(),
                kind: bait.kind,
                target: bait.target,
            },
        ]);
        let crafted_tree = inject_object_unchecked(&crafted, &crafted_tree);
        let config_before = fs::read(crafted.repo.dir().join("config")).unwrap();
        let from = record_restore(&mut crafted, &crafted_tree);
        let result = checkout::checkout(
            &crafted.repo,
            &mut crafted.idx,
            &crafted.device,
            &from,
            &crafted_tree,
        );
        assert!(
            result.is_err(),
            "checkout accepted a tree containing {name}"
        );
        assert_eq!(root_listing(&root(&crafted)), Vec::<String>::new());
        assert_eq!(
            fs::read(crafted.repo.dir().join("config")).unwrap(),
            config_before,
            "{name} reached the repository's own config"
        );
    }

    let probe = TestDir::new("sor-fold-probe");
    let sor = probe.path().join(".sor");
    fs::write(&sor, b"probe").unwrap();
    let folded = match fs::symlink_metadata(probe.path().join(".ſor")) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => panic!("could not probe .ſor on this volume: {e}"),
    };
    println!("NTFS fold probe: .ſor resolves to .sor = {folded}");
}

#[test]
fn an_83_short_name_alias_is_unmaterialized_and_the_long_file_is_untouched() {
    let mut f = fixture("short-name-alias");
    write(&f, "longfilename.txt", b"long file bytes");
    let alias_path = root(&f).join("LONGFI~1.TXT");
    if fs::symlink_metadata(&alias_path).is_err() {
        println!("SKIP 8.3 alias: this volume does not create 8.3 short names");
        return;
    }
    assert!(snap(&mut f).op.is_some());

    let mut map = current_flat(&f);
    put_path(&mut map, "LONGFI~1.TXT", file(&f, b"alias content"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert_eq!(report.unmaterialized, vec![b"LONGFI~1.TXT".to_vec()]);
    assert_eq!(
        reason_of(&f, b"LONGFI~1.TXT"),
        problem_reason(Problem::ShortNameAlias)
    );
    assert_eq!(read(&f, "longfilename.txt").unwrap(), b"long file bytes");
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);
}

fn long_paths_enabled() -> Option<bool> {
    let output = Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem",
            "/v",
            "LongPathsEnabled",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return Some(false);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if line.to_ascii_lowercase().contains("longpathsenabled") {
            return line
                .split_whitespace()
                .last()
                .map(|value| value != "0x0" && value != "0");
        }
    }
    Some(false)
}

#[test]
fn a_300_character_path_round_trips_with_long_paths_disabled() {
    match long_paths_enabled() {
        Some(false) => {}
        Some(true) => {
            println!("SKIP long path: LongPathsEnabled is on in this machine's registry");
            return;
        }
        None => {
            println!("SKIP long path: could not read the LongPathsEnabled setting");
            return;
        }
    }

    let mut f = fixture("long-path");
    let first = "a".repeat(110);
    let second = "b".repeat(110);
    let leaf = "f".repeat(78);
    let rel = format!("{first}/{second}/{leaf}");
    assert_eq!(rel.len(), 300);
    let mut map = BTreeMap::new();
    put_path(&mut map, &rel, file(&f, b"long path bytes"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert_eq!(report.written, vec![rel.as_bytes().to_vec()]);
    assert_eq!(read(&f, &rel).unwrap(), b"long path bytes");
    assert!(root(&f).join(&rel).to_string_lossy().len() > 300);
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_file_held_open_is_pending_then_completes_after_the_handle_closes() {
    use std::os::windows::fs::OpenOptionsExt;

    let mut f = fixture("held-open");
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f).op.is_some());
    let mut map = current_flat(&f);
    put_path(&mut map, "a.txt", file(&f, b"two"));
    let to = build_tree(f.repo.store(), &map).unwrap();

    let mut held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(root(&f).join("a.txt"))
        .unwrap();
    let report = go(&mut f, &to);
    assert_eq!(report.pending, vec![b"a.txt".to_vec()]);
    assert_eq!(
        reason_of(&f, b"a.txt"),
        pqvcs_cli::wc::state::reason::IN_USE.to_vec()
    );
    let mut old_bytes = Vec::new();
    std::io::Read::read_to_end(&mut held, &mut old_bytes).unwrap();
    assert_eq!(old_bytes, b"one");

    let snapshot = snap(&mut f);
    assert_eq!(
        snapshot.op, None,
        "the wanted entry stays across a snapshot"
    );
    assert_eq!(current_tree(&f), to);
    assert!(matches!(
        record_of(&f, "a.txt"),
        Some(PathState::Pending {
            wanted: Some(_),
            ..
        })
    ));

    drop(held);
    let retry = checkout::retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(retry.written, vec![b"a.txt".to_vec()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
    assert!(matches!(record_of(&f, "a.txt"), Some(PathState::Normal(_))));
    assert_eq!(snap(&mut f).op, None);
}

#[test]
fn a_read_only_file_is_pending_with_its_own_reason() {
    let mut f = fixture("read-only");
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f).op.is_some());
    let path = root(&f).join("a.txt");
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&path, permissions.clone()).unwrap();

    let mut map = current_flat(&f);
    put_path(&mut map, "a.txt", file(&f, b"two"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert_eq!(report.pending, vec![b"a.txt".to_vec()]);
    assert_eq!(
        reason_of(&f, b"a.txt"),
        pqvcs_cli::wc::state::reason::READ_ONLY.to_vec()
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"one");
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);

    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    fs::set_permissions(&path, permissions).unwrap();
    let retry = checkout::retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(retry.written, vec![b"a.txt".to_vec()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
    assert_eq!(snap(&mut f).op, None);
}

#[test]
fn a_junction_in_a_parent_path_is_never_written_through() {
    let mut f = fixture("junction-parent");
    let root = root(&f);
    let outside = root.parent().unwrap().join("junction-outside");
    fs::create_dir_all(&outside).unwrap();
    let link = root.join("link");
    let output = Command::new("cmd")
        .arg("/c")
        .arg("mklink")
        .arg("/J")
        .arg(&link)
        .arg(&outside)
        .output()
        .unwrap();
    if !output.status.success() || !link.exists() {
        println!(
            "SKIP junction: cmd /c mklink /J failed with status {:?}",
            output.status.code()
        );
        return;
    }

    let mut map = BTreeMap::new();
    put_path(&mut map, "link/x", file(&f, b"inside"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    go(&mut f, &to);

    assert!(
        !outside.join("x").exists(),
        "checkout wrote through the junction"
    );
    assert!(
        fs::read_link(&link).is_err(),
        "the junction itself was not replaced"
    );
    assert_eq!(read(&f, "link/x").unwrap(), b"inside");
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_symlink_is_real_when_allowed_and_a_plain_file_otherwise() {
    let mut f = fixture("symlink");
    let mut map = BTreeMap::new();
    put_path(&mut map, "l", entry(&f, EntryKind::Symlink, b"target.txt"));
    put_path(&mut map, "target.txt", file(&f, b"target"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    go(&mut f, &to);

    match record_of(&f, "l") {
        Some(PathState::Normal(_)) => {
            assert_eq!(
                fs::read_link(root(&f).join("l")).unwrap(),
                Path::new("target.txt")
            );
            println!("symlink probe: real symlink ran; SKIP fallback: this machine has symlink privilege");
        }
        Some(PathState::SymlinkAsFile { .. }) => {
            assert_eq!(read(&f, "l").unwrap(), b"target.txt");
            println!("symlink probe: no symlink privilege; plain-file fallback used");
        }
        other => panic!("unexpected symlink state: {other:?}"),
    }
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);
}

#[test]
fn the_executable_kind_is_kept_on_windows() {
    let mut f = fixture("executable-kind");
    let mut map = BTreeMap::new();
    put_path(
        &mut map,
        "run",
        entry(&f, EntryKind::Executable, b"#!cmd echo off\r\n"),
    );
    let to = build_tree(f.repo.store(), &map).unwrap();
    go(&mut f, &to);

    assert_eq!(read(&f, "run").unwrap(), b"#!cmd echo off\r\n");
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_flat(&f)[&b"run"[..]].kind, EntryKind::Executable);
    assert_eq!(current_tree(&f), to);
}

#[test]
fn crlf_bytes_round_trip_and_the_change_is_line_endings_only() {
    let mut f = fixture("crlf");
    let crlf = b"one\r\ntwo\r\n";
    let lf = b"one\ntwo\n";
    let mut map = BTreeMap::new();
    put_path(&mut map, "notes.txt", file(&f, crlf));
    let to = build_tree(f.repo.store(), &map).unwrap();
    go(&mut f, &to);

    assert_eq!(read(&f, "notes.txt").unwrap(), crlf);
    assert_eq!(
        snap(&mut f).op,
        None,
        "bytes are never line-ending converted"
    );

    write(&f, "notes.txt", lf);
    let snapshot = snap(&mut f);
    assert!(snapshot.op.is_some(), "the LF-only edit is still recorded");
    let entry = current_flat(&f)[&b"notes.txt"[..]].clone();
    let stored = read_file(f.repo.store(), &entry.target).unwrap();
    assert_eq!(stored, lf);
    assert!(
        line_endings_only(crlf, &stored),
        "the before/after pair is the input `ord status` must label as line endings only"
    );
}

#[test]
fn a_non_unicode_name_is_skipped_with_a_warning() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let mut f = fixture("non-unicode-name");
    let name = OsString::from_wide(&[
        u16::from(b'b'),
        u16::from(b'a'),
        u16::from(b'd'),
        0xd800,
        u16::from(b'.'),
        u16::from(b't'),
        u16::from(b'x'),
        u16::from(b't'),
    ]);
    let path = root(&f).join(&name);
    if let Err(error) = fs::write(&path, b"non-unicode") {
        println!("SKIP non-Unicode name: this machine could not create one: {error}");
        return;
    }
    write(&f, "ok", b"ok");
    let report = snap(&mut f);

    let bad_names: Vec<&Warning> = report
        .warnings
        .iter()
        .filter(|w| matches!(w, Warning::BadName { .. }))
        .collect();
    assert_eq!(bad_names.len(), 1, "{:?}", report.warnings);
    let Warning::BadName { path } = bad_names[0] else {
        panic!("not a BadName warning");
    };
    assert!(
        path.starts_with(b"bad"),
        "{}",
        String::from_utf8_lossy(path)
    );
    let flat = current_flat(&f);
    assert_eq!(flat.len(), 1, "{flat:?}");
    assert!(flat.contains_key(&b"ok"[..]));
}
