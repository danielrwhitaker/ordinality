//! Property 12: Checkout never loses bytes that aren't stored.
//!
//! Requirements 9.2, 9.4, 9.5, 9.6, 9.7, 9.8.

#![cfg(feature = "fault-injection")]

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;

use pqvcs_cli_core::keys::Signer;
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::CliError;
use pqvcs_cli_wc::wc::build_tree;
use pqvcs_cli_wc::wc::checkout::{
    begin, checkout, fault, marker_path, resume_report, retry_pending_report, CheckoutReport,
};
use pqvcs_cli_wc::wc::scan::snapshot_with;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::common::{self, join, Rng, TestDir};

struct Fixture<'a> {
    _dir: TestDir,
    repo: Repo,
    idx: OpIndex,
    device: &'a Signer,
}

fn fixture(device: &Signer) -> Fixture<'_> {
    let dir = TestDir::new("checkout-safety");
    let repo = Repo::init(dir.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    Fixture {
        _dir: dir,
        repo,
        idx,
        device,
    }
}

fn is_below(path: &[u8], dir: &[u8]) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.first() == Some(&b'/'))
}

fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i))
}

fn flatten(
    store: &dyn ObjectStore,
    tree: &Tree,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) {
    for e in tree.entries() {
        let path = join(prefix, &e.name);
        if e.kind == EntryKind::Directory
            && let Ok(sub) = Tree::decode(&store.get(&e.target).unwrap())
        {
            flatten(store, &sub, &path, out);
            continue;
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

fn load_flat(store: &dyn ObjectStore, tree: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
    let root = Tree::decode(&store.get(tree).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten(store, &root, b"", &mut flat);
    flat
}

fn put_path(map: &mut BTreeMap<Vec<u8>, Entry>, path: Vec<u8>, entry: Entry) {
    let below: Vec<Vec<u8>> = map.keys().filter(|k| is_below(k, &path)).cloned().collect();
    for k in below {
        map.remove(&k);
    }
    for a in ancestors(&path) {
        map.remove(a);
    }
    map.insert(path, entry);
}

fn remove_path(map: &mut BTreeMap<Vec<u8>, Entry>, path: &[u8]) {
    let gone: Vec<Vec<u8>> = map
        .keys()
        .filter(|k| k.as_slice() == path || is_below(k, path))
        .cloned()
        .collect();
    for k in gone {
        map.remove(&k);
    }
}

fn abs_path(root: &Path, rel: &[u8]) -> PathBuf {
    let mut out = root.to_path_buf();
    for c in rel.split(|&b| b == b'/') {
        out.push(std::str::from_utf8(c).unwrap());
    }
    out
}

fn write_working(root: &Path, path: &[u8], bytes: &[u8]) {
    let abs = abs_path(root, path);
    if let Some(parent) = abs.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(abs, bytes).unwrap();
}

fn init(f: &mut Fixture<'_>) {
    let store = f.repo.store();
    let tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: vec![],
        time: 0,
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::INIT,
        &view,
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
}

fn current_tree(f: &Fixture<'_>) -> ObjectId {
    let store = f.repo.store();
    let view_id = f.idx.current_view().unwrap();
    let view = View::decode(&store.get(view_id).unwrap()).unwrap();
    Change::decode(&store.get(&view.working_copy).unwrap())
        .unwrap()
        .tree
}

fn file_entry(f: &Fixture<'_>, bytes: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: store_file(
            f.repo.store(),
            f.repo.config().hash,
            bytes,
            &ChunkerParams::default(),
        )
        .unwrap(),
    }
}

fn put_file(f: &Fixture<'_>, map: &mut BTreeMap<Vec<u8>, Entry>, path: &[u8], bytes: &[u8]) {
    let entry = file_entry(f, bytes);
    put_path(map, path.to_vec(), entry);
}

fn begin_restore(f: &Fixture<'_>, to: &ObjectId) -> Result<ObjectId, CliError> {
    let from = current_tree(f);
    begin(&f.repo, &from, to).map(|()| from)
}

fn record_restore_after_begin(f: &mut Fixture<'_>, to: &ObjectId) {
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
    let v = View::new(rev.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::RESTORE,
        &v,
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
}

fn restore_and_checkout(f: &mut Fixture<'_>, to: &ObjectId) -> CheckoutReport {
    let from = begin_restore(f, to).unwrap();
    record_restore_after_begin(f, to);
    let report = checkout(&f.repo, &mut f.idx, f.device, &from, to).unwrap();
    assert!(!marker_path(&f.repo).exists());
    report
}

fn collect_disk_files(root: &Path) -> BTreeMap<Vec<u8>, Vec<u8>> {
    fn walk(dir: &Path, prefix: &[u8], at_root: bool, out: &mut BTreeMap<Vec<u8>, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if at_root && (name == ".ord" || name == ".git") {
                continue;
            }
            let path = join(prefix, name.as_bytes());
            let ft = entry.file_type().unwrap();
            if ft.is_dir() && !ft.is_symlink() {
                walk(&entry.path(), &path, false, out);
            } else if ft.is_file() {
                out.insert(path, fs::read(entry.path()).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, b"", true, &mut out);
    out
}

fn assert_no_temp_files(root: &Path) {
    fn walk(dir: &Path, at_root: bool) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".ord-tmp-"),
                "temporary file left: {}",
                entry.path().display()
            );
            let ft = entry.file_type().unwrap();
            if ft.is_dir() && !ft.is_symlink() && !(at_root && name == ".ord") {
                walk(&entry.path(), false);
            }
        }
    }
    walk(root, true);
}

fn tree_payloads(store: &dyn ObjectStore, tree: &ObjectId) -> BTreeMap<Vec<u8>, Vec<u8>> {
    load_flat(store, tree)
        .into_iter()
        .filter_map(|(path, entry)| {
            matches!(
                entry.kind,
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink
            )
            .then(|| read_file(store, &entry.target).unwrap())
            .map(|bytes| (path, bytes))
        })
        .collect()
}

fn assert_disk_matches_current(f: &Fixture<'_>) {
    let want = tree_payloads(f.repo.store(), &current_tree(f));
    let got = collect_disk_files(f.repo.root());
    assert_eq!(got, want);
}

fn payloads_in_operations(f: &Fixture<'_>, rescue_only: bool) -> BTreeSet<(Vec<u8>, Vec<u8>)> {
    let mut out = BTreeSet::new();
    let store = f.repo.store();
    for op in f.idx.ops() {
        if rescue_only && op.op_type != op_type::RESCUE {
            continue;
        }
        for rev in &op.created {
            let change = Change::decode(&store.get(rev).unwrap()).unwrap();
            out.extend(tree_payloads(store, &change.tree));
        }
    }
    out
}

fn assert_precious_safe(
    f: &Fixture<'_>,
    precious: &[(Vec<u8>, Vec<u8>)],
    rescue_only: bool,
    phase: &str,
) {
    let disk = collect_disk_files(f.repo.root());
    let stored = payloads_in_operations(f, rescue_only);
    for (path, bytes) in precious {
        let on_disk = disk.get(path) == Some(bytes);
        let stored_at_path = stored.iter().any(|(p, b)| p == path && b == bytes);
        assert!(
            on_disk || stored_at_path,
            "{phase}: lost {} bytes at {}: {bytes:?}",
            bytes.len(),
            String::from_utf8_lossy(path)
        );
    }
}

fn unique_bytes(rng: &mut Rng, tag: &str, serial: usize) -> Vec<u8> {
    let mut out = format!("{tag}:{serial}:").into_bytes();
    for _ in 0..rng.range(0, 48) {
        out.push(rng.below(256) as u8);
    }
    out
}

const INITIAL_POOL: &[&str] = &[
    "a.txt",
    "b.txt",
    "c.bin",
    "dir/d.txt",
    "dir/e.bin",
    "dir/sub/f.txt",
    "other/g.txt",
    "other/sub/h.txt",
    "deep/i/j.txt",
    "deep/k/l.txt",
    "z-last.txt",
];

fn initial_paths(rng: &mut Rng) -> Vec<Vec<u8>> {
    let mut paths = vec![b"a.txt".to_vec(), b"b.txt".to_vec()];
    let want = rng.range(5, 8);
    while paths.len() < want {
        let p = rng.pick(INITIAL_POOL).as_bytes().to_vec();
        if !paths.contains(&p) {
            paths.push(p);
        }
    }
    paths
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrashKind {
    MarkerWritten,
    Started,
    RescueRecorded,
    BeforeReplace,
    TempCreated,
    PathDone(usize),
    // Only Windows can portably produce the sharing violation that reaches
    // this point; the Unix matrix uses a read-only Pending_Path instead.
    #[cfg_attr(not(windows), allow(dead_code))]
    RetryWait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingMode {
    None,
    ReadOnly,
    #[cfg_attr(not(windows), allow(dead_code))]
    Held,
}

#[cfg(windows)]
fn retry_crash() -> (CrashKind, PendingMode) {
    (CrashKind::RetryWait, PendingMode::Held)
}

#[cfg(not(windows))]
fn retry_crash() -> (CrashKind, PendingMode) {
    // There is no portable way to make a sharing violation. A read-only file
    // still exercises the pending-path and retry recovery path on other platforms.
    (CrashKind::PathDone(1), PendingMode::ReadOnly)
}

fn crash_and_pending(case: u64) -> (CrashKind, PendingMode) {
    match case % 10 {
        0 => (CrashKind::MarkerWritten, PendingMode::None),
        1 => (CrashKind::Started, PendingMode::None),
        2 => (CrashKind::RescueRecorded, PendingMode::None),
        3 => (CrashKind::BeforeReplace, PendingMode::None),
        4 => (CrashKind::TempCreated, PendingMode::None),
        5 => (CrashKind::PathDone(1), PendingMode::ReadOnly),
        6 => (CrashKind::PathDone(2), PendingMode::None),
        7 => retry_crash(),
        8 => (CrashKind::RescueRecorded, PendingMode::ReadOnly),
        _ => (CrashKind::TempCreated, PendingMode::None),
    }
}

struct FaultGuard;

impl Drop for FaultGuard {
    fn drop(&mut self) {
        fault::clear();
    }
}

struct ReadonlyGuard(PathBuf);

impl Drop for ReadonlyGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(&self.0) {
            let mut permissions = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            let _ = fs::set_permissions(&self.0, permissions);
        }
    }
}

fn make_readonly(path: &Path) -> ReadonlyGuard {
    let meta = fs::metadata(path).unwrap();
    let mut permissions = meta.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions).unwrap();
    ReadonlyGuard(path.to_path_buf())
}

#[cfg(windows)]
fn hold_closed(path: &Path) -> Option<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;

    Some(
        fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(path)
            .unwrap(),
    )
}

#[cfg(not(windows))]
fn hold_closed(_path: &Path) -> Option<fs::File> {
    None
}

fn run_case(case: u64, device: &Signer) {
    let mut rng = Rng::new(case);
    let mut f = fixture(device);
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let (crash, pending_mode) = crash_and_pending(case);
    let force_rescue = matches!(crash, CrashKind::RescueRecorded);

    // The initial working copy: portable names, nested directories, binary-ish
    // contents, and ignore rules that make some blockers ignored rather than
    // merely untracked.
    write_working(&root, b".gitignore", b"*.log\n");
    let paths = initial_paths(&mut rng);
    let mut serial = 0usize;
    for path in &paths {
        serial += 1;
        let bytes = unique_bytes(&mut rng, "initial", serial);
        write_working(&root, path, &bytes);
    }
    assert!(snapshot_with(&f.repo, &mut f.idx, f.device, &[])
        .unwrap()
        .op
        .is_some());
    let source_tree = current_tree(&f);
    let source_flat = load_flat(f.repo.store(), &source_tree);

    // The target tree: one guaranteed write at a.txt, random modifications,
    // removals and file/directory replacements elsewhere, plus new nested
    // paths. All objects are stored before the Operation, as the command would.
    let mut target = source_flat.clone();
    let mut changed_existing = vec![b"a.txt".to_vec()];
    let mut modified = vec![b"a.txt".to_vec()];
    serial += 1;
    let bytes = unique_bytes(&mut rng, "target-a", serial);
    put_file(&f, &mut target, b"a.txt", &bytes);

    for path in paths.iter().skip(2) {
        match rng.below(10) {
            0..=2 => {
                serial += 1;
                let bytes = unique_bytes(&mut rng, "target-edit", serial);
                put_file(&f, &mut target, path, &bytes);
                changed_existing.push(path.clone());
                modified.push(path.clone());
            }
            3 => {
                remove_path(&mut target, path);
                changed_existing.push(path.clone());
            }
            4 => {
                remove_path(&mut target, path);
                let child = join(path, b"inside.txt");
                serial += 1;
                let bytes = unique_bytes(&mut rng, "target-child", serial);
                put_file(&f, &mut target, &child, &bytes);
                changed_existing.push(path.clone());
            }
            _ => {}
        }
    }

    let pending_path = b"b.txt".to_vec();
    if pending_mode != PendingMode::None && !changed_existing.contains(&pending_path) {
        serial += 1;
        let bytes = unique_bytes(&mut rng, "target-b", serial);
        put_file(&f, &mut target, &pending_path, &bytes);
        changed_existing.push(pending_path.clone());
        modified.push(pending_path.clone());
    }

    let base_addition = rng
        .pick(&["inway/spot.log", "inway/deep/spot.txt", "znew/spot.log"])
        .as_bytes()
        .to_vec();
    serial += 1;
    let bytes = unique_bytes(&mut rng, "target-add", serial);
    put_file(&f, &mut target, &base_addition, &bytes);
    let mut additions = vec![base_addition.clone()];

    const ADD_POOL: &[&str] = &[
        "new0.txt",
        "newdir/n1.txt",
        "newdir/sub/n2.log",
        "dir/n3.txt",
        "other/new/n4.txt",
        "x/y/z.txt",
    ];
    for _ in 0..rng.range(1, 3) {
        let path = rng.pick(ADD_POOL).as_bytes().to_vec();
        if additions.contains(&path) {
            continue;
        }
        serial += 1;
        let bytes = unique_bytes(&mut rng, "target-extra", serial);
        put_file(&f, &mut target, &path, &bytes);
        additions.push(path);
    }
    let target_tree = build_tree(f.repo.store(), &target).unwrap();
    assert_ne!(target_tree, source_tree);

    // Bytes that are on disk but not named by any Revision yet. Each one must
    // survive on disk or be rescued before anything overwrites or removes it.
    let mut precious = Vec::new();
    let mut unsaved_candidates: Vec<Vec<u8>> = changed_existing
        .iter()
        .filter(|p| *p != b"a.txt" && *p != b"b.txt")
        .cloned()
        .collect();
    let unsaved_count = if force_rescue || rng.chance(3, 4) {
        rng.range(1, 2)
    } else {
        0
    };
    for _ in 0..unsaved_count {
        if unsaved_candidates.is_empty() {
            break;
        }
        let index = rng.below(unsaved_candidates.len());
        let path = unsaved_candidates.remove(index);
        serial += 1;
        let bytes = unique_bytes(&mut rng, "unsaved", serial);
        write_working(&root, &path, &bytes);
        precious.push((path, bytes));
    }

    if force_rescue || rng.chance(3, 4) {
        let parent = base_addition
            .iter()
            .position(|&b| b == b'/')
            .map(|cut| base_addition.get(..cut).unwrap_or_default().to_vec());
        let blocker = if rng.chance(1, 3) {
            parent.unwrap_or_else(|| base_addition.clone())
        } else {
            base_addition.clone()
        };
        serial += 1;
        let bytes = unique_bytes(&mut rng, "in-the-way", serial);
        write_working(&root, &blocker, &bytes);
        precious.push((blocker, bytes));
    }

    let mut readonly_guard = None;
    let mut held = None;
    if pending_mode != PendingMode::None {
        let abs = abs_path(&root, &pending_path);
        match pending_mode {
            PendingMode::ReadOnly => readonly_guard = Some(make_readonly(&abs)),
            PendingMode::Held => held = hold_closed(&abs),
            PendingMode::None => {}
        }
    }

    // The hook writes a late edit at the first replacement of a.txt. Whether
    // the same point also stops the checkout depends on the case, so both the
    // per-path re-check and recovery after a crash before that re-check are
    // exercised.
    let late_path = b"a.txt".to_vec();
    let late_abs = abs_path(&root, &late_path);
    serial += 1;
    let late_bytes = unique_bytes(&mut rng, "late-edit", serial);
    let late_for_hook = late_bytes.clone();
    let late_written = Rc::new(Cell::new(false));
    let stop_seen = Rc::new(Cell::new(false));
    let late_hook_path = late_path.clone();
    let late_written_hook = Rc::clone(&late_written);
    let stop_seen_hook = Rc::clone(&stop_seen);

    let begin_result;
    let mut checkout_result = None;
    {
        fault::set(move |point| {
            if let fault::Point::BeforeReplace(path) = point
                && *path == late_hook_path
                && !late_written_hook.get()
            {
                fs::write(&late_abs, &late_for_hook).unwrap();
                late_written_hook.set(true);
            }
            let stop = match (crash, point) {
                (CrashKind::MarkerWritten, fault::Point::MarkerWritten) => true,
                (CrashKind::Started, fault::Point::Started) => true,
                (CrashKind::RescueRecorded, fault::Point::RescueRecorded) => true,
                (CrashKind::BeforeReplace, fault::Point::BeforeReplace(path)) => *path == late_path,
                (CrashKind::TempCreated, fault::Point::TempCreated(_)) => true,
                (CrashKind::RetryWait, fault::Point::RetryWait(_)) => true,
                (CrashKind::PathDone(want), fault::Point::PathDone(done)) => *done >= want,
                _ => false,
            };
            if stop {
                stop_seen_hook.set(true);
            }
            stop
        });
        let _guard = FaultGuard;
        let result = begin_restore(&f, &target_tree);
        if crash != CrashKind::MarkerWritten {
            let from = result.as_ref().unwrap().clone();
            record_restore_after_begin(&mut f, &target_tree);
            checkout_result = Some(checkout(&f.repo, &mut f.idx, f.device, &from, &target_tree));
        }
        begin_result = Some(result);
    }

    assert!(
        stop_seen.get(),
        "fault point {crash:?} did not fire in case seed {case}"
    );
    if crash == CrashKind::MarkerWritten {
        assert!(begin_result.unwrap().is_err());
        assert!(checkout_result.is_none());
    } else {
        assert!(begin_result.unwrap().is_ok());
        assert!(checkout_result.unwrap().is_err());
    }
    if late_written.get() {
        precious.push((b"a.txt".to_vec(), late_bytes));
    }

    // A held file normally stays held through recovery, so the full backoff
    // turns it into a Pending_Path. Other held-file cases release it before
    // recovery to keep the 100-case run short while still crashing in the
    // retry path.
    let hold_through_recovery = pending_mode == PendingMode::Held && case == 7;
    if pending_mode == PendingMode::Held && !hold_through_recovery {
        drop(held.take());
    }

    assert!(marker_path(&f.repo).exists());
    let completion = if crash == CrashKind::MarkerWritten {
        // The Operation was never appended, so recovery only removes the
        // marker. The retried command then performs the checkout normally.
        assert!(resume_report(&f.repo, &mut f.idx, f.device)
            .unwrap()
            .is_none());
        assert!(!marker_path(&f.repo).exists());
        restore_and_checkout(&mut f, &target_tree)
    } else {
        // The restore Operation is the commit point. Rescue Operations keep
        // the same View, so the target Tree is the current one before resume.
        assert_eq!(current_tree(&f), target_tree);
        resume_report(&f.repo, &mut f.idx, f.device)
            .unwrap()
            .unwrap()
    };
    assert!(!marker_path(&f.repo).exists());
    assert_no_temp_files(&root);
    // Once the Pending_Path is recorded the lock has done its job; keeping it
    // would only make the test's own disk inventory fail on Windows.
    drop(held.take());
    assert_precious_safe(&f, &precious, true, "after recovery");

    let expect_pending = match pending_mode {
        PendingMode::None => false,
        PendingMode::ReadOnly => true,
        PendingMode::Held => hold_through_recovery,
    };
    if expect_pending {
        assert!(
            completion.pending.contains(&pending_path),
            "pending path missing from {completion:?}"
        );
    }
    if let Some(guard) = readonly_guard.take() {
        drop(guard);
    }
    drop(held.take());
    if expect_pending {
        let retried = retry_pending_report(&f.repo, &mut f.idx, f.device).unwrap();
        if target.contains_key(&pending_path) {
            assert!(
                retried.written.contains(&pending_path),
                "pending write was not retried: {retried:?}"
            );
        } else {
            assert!(
                retried.removed.contains(&pending_path),
                "pending removal was not retried: {retried:?}"
            );
        }
    }

    // The rest of the new command: Snapshot records any user edit recovery
    // deliberately left on disk. Afterwards the materialized disk is exactly
    // the current View's Tree.
    snapshot_with(&f.repo, &mut f.idx, f.device, &[]).unwrap();
    assert_disk_matches_current(&f);
    assert_no_temp_files(&root);

    // A second checkout, back to the Tree the first command started from,
    // must not strand bytes rescued or snapshotted during recovery either.
    restore_and_checkout(&mut f, &source_tree);
    let second_snapshot = snapshot_with(&f.repo, &mut f.idx, f.device, &[]).unwrap();
    assert!(
        second_snapshot.op.is_none(),
        "second checkout left the disk different from its View: {second_snapshot:?}"
    );
    assert_eq!(current_tree(&f), source_tree);
    assert_disk_matches_current(&f);
    assert_no_temp_files(&root);
    assert_precious_safe(&f, &precious, false, "after the second checkout");
}

const CHECKOUT_SAFETY_SHARDS: usize = 8;

static SHARED_SIGNER: OnceLock<Signer> = OnceLock::new();

fn shared_signer() -> &'static Signer {
    SHARED_SIGNER.get_or_init(|| Signer::Device(KeyPair::generate(Profile::Default).unwrap()))
}

fn checkout_never_loses_bytes_that_arent_stored_shard(shard: usize) {
    let cases = common::shard_indices_with_offset(
        common::cases(100),
        shard,
        CHECKOUT_SAFETY_SHARDS,
        common::shard_offset("prop_checkout_safety"),
    );
    if cases.is_empty() {
        return;
    }
    let device = shared_signer();
    common::run_parallel(
        &cases,
        |case| format!("checkout safety case seed {case} failed"),
        |&case| {
            run_case(case, device);
            Ok(())
        },
    )
    .unwrap_or_else(|failure| panic!("{failure}"));
}

// Feature: m2-local-daily-driver, Property 12: Checkout never loses bytes that aren't stored
#[test]
fn checkout_never_loses_bytes_that_arent_stored_shard_0() {
    checkout_never_loses_bytes_that_arent_stored_shard(0);
}

#[test]
fn checkout_never_loses_bytes_that_arent_stored_shard_1() {
    checkout_never_loses_bytes_that_arent_stored_shard(1);
}

#[test]
fn checkout_never_loses_bytes_that_arent_stored_shard_2() {
    checkout_never_loses_bytes_that_arent_stored_shard(2);
}

#[test]
fn checkout_never_loses_bytes_that_arent_stored_shard_3() {
    checkout_never_loses_bytes_that_arent_stored_shard(3);
}

#[test]
fn checkout_never_loses_bytes_that_arent_stored_shard_4() {
    checkout_never_loses_bytes_that_arent_stored_shard(4);
}

#[test]
fn checkout_never_loses_bytes_that_arent_stored_shard_5() {
    checkout_never_loses_bytes_that_arent_stored_shard(5);
}

#[test]
fn checkout_never_loses_bytes_that_arent_stored_shard_6() {
    checkout_never_loses_bytes_that_arent_stored_shard(6);
}

#[test]
fn checkout_never_loses_bytes_that_arent_stored_shard_7() {
    checkout_never_loses_bytes_that_arent_stored_shard(7);
}
