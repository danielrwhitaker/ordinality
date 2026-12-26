#[cfg(unix)]
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_wc::wc::build_tree;
use pqvcs_cli_wc::wc::checkout::dir_cache::probe::checkout_probe;
use pqvcs_cli_wc::wc::checkout::dir_cache::DirCache;
use pqvcs_cli_wc::wc::checkout::fault;
use pqvcs_cli_wc::wc::checkout::fault::Point;
use pqvcs_cli_wc::wc::checkout::plan::{name_problem_for_platform, plan_and_diff_trees, Plan};
use pqvcs_cli_wc::wc::checkout::sync::{PendingSync, SyncPool, SYNC_WORKERS};
use pqvcs_cli_wc::wc::checkout::REPOSITORY_ALIAS;
use pqvcs_cli_wc::wc::checkout::{
    abs_path, clash_losers, drop_probe, drop_records, drop_records_keeping, format_marker,
    legacy_drop, listing_has_folded_name, load_flat, os_bytes, parse_marker, put_path, reason,
    rescue_parent, same_entry, temp_path, Action, Ctx, Listing, Marker, MarkerDirty, PreparedWrite,
    Staged,
};
#[cfg(unix)]
use pqvcs_cli_wc::wc::checkout::{is_real_dir, os_name_for_unix};
use pqvcs_cli_wc::wc::portable::NameFolding;
use pqvcs_cli_wc::wc::portable::Problem;
use pqvcs_cli_wc::wc::state::{
    self, Entry, PathState, WcFingerprint, WcRecord, WcRecords, WcState,
};
use pqvcs_cli_wc::wc::tree::TreeCache;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
#[cfg(unix)]
use std::io;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;
mod cases_1;
mod cases_2;
mod cases_3;
mod dir_cache_tests;
mod plan_tests;
mod sync_pool_tests;
#[cfg(target_os = "linux")]
mod syncfs_tests;
mod windows_fast_path_tests;

use crate::test_support::{
    assert_no_temp_files, blob, current_tree, file, go, read, record_restore, root, setup,
    snap_changed as snap, write,
};
use pqvcs_cli_core::ops::test_support::Fixture;
use pqvcs_cli_wc::wc::checkout::{
    checkout, marker_path, resume_report, retry_pending_report, CheckoutReport,
};
use pqvcs_cli_wc::wc::portable::Normalization;
use std::cell::Cell;

pub(super) fn current_flat(f: &Fixture) -> BTreeMap<Vec<u8>, Entry> {
    load_flat(f.repo.store(), &current_tree(f)).unwrap().1
}

pub(super) fn tree_of(f: &Fixture, map: &BTreeMap<Vec<u8>, Entry>) -> ObjectId {
    build_tree(f.repo.store(), map).unwrap()
}

pub(super) fn with(
    mut map: BTreeMap<Vec<u8>, Entry>,
    path: &str,
    e: Option<Entry>,
) -> BTreeMap<Vec<u8>, Entry> {
    match e {
        Some(e) => put_path(&mut map, path.as_bytes().to_vec(), e),
        None => {
            map.remove(path.as_bytes());
        }
    }
    map
}

/// The content of `path` in the Revision `rev`'s Tree.
fn content_in(f: &Fixture, rev: &ObjectId, path: &str) -> Option<Vec<u8>> {
    let store = f.repo.store();
    let change = Change::decode(&store.get(rev).unwrap()).unwrap();
    let flat = load_flat(store, &change.tree).unwrap().1;
    flat.get(path.as_bytes())
        .map(|e| read_file(store, &e.target).unwrap())
}

/// Each path with the reason WC_State records for it.
fn with_reasons(f: &Fixture, paths: &[Vec<u8>]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let s = WcState::load(&f.repo).unwrap();
    paths
        .iter()
        .map(|p| {
            let why = match &s.records[p].state {
                PathState::Unmaterialized { reason, .. } | PathState::Pending { reason, .. } => {
                    reason.clone()
                }
                other => panic!("{other:?}"),
            };
            (p.clone(), why)
        })
        .collect()
}

struct LegacyDropGuard;

impl LegacyDropGuard {
    fn new(enabled: bool) -> Self {
        legacy_drop::set(enabled);
        Self
    }
}

impl Drop for LegacyDropGuard {
    fn drop(&mut self) {
        legacy_drop::set(false);
    }
}

fn assert_checkout_differential(
    folding: Option<NameFolding>,
    scenario: impl Fn(&mut Fixture) -> Vec<CheckoutReport>,
) {
    let legacy = run_checkout_once(true, folding, &scenario);
    let optimized = run_checkout_once(false, folding, &scenario);
    assert_eq!(legacy.0, optimized.0);
    assert_eq!(legacy.1, optimized.1);
}

#[cfg(all(unix, not(target_os = "macos")))]
fn write_byte_path_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
    write(f, "a/b", b"old");
    write(f, "ab", b"neighbor");
    for (rel, bytes) in [
        (b"raw/\xff".as_slice(), b"raw-old".as_slice()),
        (b"raw/\x01control".as_slice(), b"control".as_slice()),
    ] {
        let p = abs_path(&root(f), rel).unwrap();
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }
    assert!(snap(f));
    let original = current_flat(f);
    let target = with(original.clone(), "a/b", None);
    let mut target = with(target, "a", Some(file(f, b"replacement")));
    let entry = file(f, b"raw-new");
    put_path(&mut target, b"raw/\xff".to_vec(), entry);
    let first = go(f, &tree_of(f, &target));
    let second = go(f, &tree_of(f, &original));
    vec![first, second]
}

#[allow(clippy::permissions_set_readonly_false)]
fn pending_obstructed_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
    write(f, "config/sub/settings.toml", b"old");
    assert!(snap(f));
    let path = root(f).join("config/sub/settings.toml");
    let mut perm = fs::metadata(&path).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&path, perm.clone()).unwrap();

    let to = tree_of(f, &with(BTreeMap::new(), "config", Some(file(f, b"new"))));
    let first = go(f, &to);
    let second = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    perm.set_readonly(false);
    fs::set_permissions(&path, perm).unwrap();
    vec![first, second]
}

fn resume_left_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
    write(f, "config", b"v1");
    assert!(snap(f));
    let to = tree_of(
        f,
        &with(BTreeMap::new(), "config/defaults", Some(file(f, b"d1"))),
    );
    let from = record_restore(f, &to);
    fault::set(|p| *p == Point::Started);
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    write(f, "config", b"user edit");
    let resumed = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    vec![resumed]
}

fn case_transition_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
    let lower = file(f, b"lower");
    let map = with(BTreeMap::new(), "README", Some(file(f, b"upper")));
    let map = with(map, "readme", Some(lower.clone()));
    let clash = tree_of(f, &map);
    let first = go(f, &clash);

    let resolved = tree_of(f, &with(BTreeMap::new(), "readme", Some(lower)));
    let second = go(f, &resolved);

    let upper = tree_of(
        f,
        &with(BTreeMap::new(), "README", Some(file(f, b"upper again"))),
    );
    let third = go(f, &upper);
    vec![first, second, third]
}

fn fixed_wc_records(f: &Fixture) -> WcRecords {
    let normal = WcRecord {
        state: PathState::Normal(file(f, b"normal")),
        size: 6,
        mtime_ns: 7,
        fingerprint: None,
    };
    let unmaterialized = WcRecord {
        state: PathState::Unmaterialized {
            entry: file(f, b"unmaterialized"),
            reason: b"blocked".to_vec(),
        },
        size: 0,
        mtime_ns: 0,
        fingerprint: None,
    };
    let pending_removal = WcRecord {
        state: PathState::Pending {
            wanted: None,
            disk: blob(f, b"pending"),
            reason: state::reason::READ_ONLY.to_vec(),
        },
        size: 7,
        mtime_ns: 9,
        fingerprint: None,
    };
    let pending_write = WcRecord {
        state: PathState::Pending {
            wanted: Some(file(f, b"wanted")),
            disk: blob(f, b"disk"),
            reason: state::reason::IN_USE.to_vec(),
        },
        size: 4,
        mtime_ns: 11,
        fingerprint: None,
    };
    let states = [normal, unmaterialized, pending_removal, pending_write];
    let keys: Vec<&[u8]> = vec![
        b"a",
        b"a/b",
        b"a/b/c",
        b"a/-first",
        b"a/z",
        b"a/\x01low",
        b"a/\xffhigh",
        b"a0",
        b"ab",
        b"x",
        b"x/y",
        b"x/y/z",
        b"\xff/nested",
    ];
    keys.into_iter()
        .enumerate()
        .map(|(i, k)| (k.to_vec(), states.get(i % states.len()).unwrap().clone()))
        .collect()
}

fn serialized_records(records: &WcRecords) -> Vec<u8> {
    WcState::from_parts(42, records.clone()).encode().unwrap()
}

fn scaling_records(record: &WcRecord, n: usize) -> WcRecords {
    let subtree = n / 10;
    let mut out = WcRecords::with_capacity(n);
    for i in 0..subtree {
        out.insert(format!("large/leaf{i:06}").into_bytes(), record.clone());
    }
    for i in subtree..n {
        out.insert(format!("other/leaf{i:06}").into_bytes(), record.clone());
    }
    out
}

fn measure_drop(records: &mut WcRecords, path: &[u8]) -> ((u64, u64), Duration) {
    drop_probe::reset();
    let start = std::time::Instant::now();
    drop_records(records, path);
    let elapsed = start.elapsed();
    (drop_probe::counts(), elapsed)
}

fn measure_one_leaf(record: &WcRecord, n: usize) -> ((u64, u64), Duration) {
    let mut best = Duration::MAX;
    let mut counts = (0, 0);
    for _ in 0..7 {
        let mut records = scaling_records(record, n);
        let (c, elapsed) = measure_replacement(&mut records, b"large/leaf000000", record);
        counts = c;
        best = best.min(elapsed);
        std::hint::black_box(&records);
    }
    (counts, best)
}

fn measure_subtree_leaves(record: &WcRecord, n: usize) -> ((u64, u64), Duration) {
    let paths: Vec<Vec<u8>> = (0..n / 10)
        .map(|i| format!("large/leaf{i:06}").into_bytes())
        .collect();
    let repetitions = if legacy_drop::enabled() && n >= 100_000 {
        1
    } else {
        3
    };
    let mut best = Duration::MAX;
    let mut counts = (0, 0);
    for _ in 0..repetitions {
        let mut records = scaling_records(record, n);
        drop_probe::reset();
        let start = std::time::Instant::now();
        for path in &paths {
            drop_records(&mut records, path);
            drop_probe::note_probe();
            records.insert(path.clone(), record.clone());
        }
        best = best.min(start.elapsed());
        counts = drop_probe::counts();
        std::hint::black_box(&records);
    }
    (counts, best)
}

fn measure_subtree_root(record: &WcRecord, n: usize) -> ((u64, u64), Duration) {
    let mut best = Duration::MAX;
    let mut counts = (0, 0);
    for _ in 0..7 {
        let mut records = scaling_records(record, n);
        let (c, elapsed) = measure_replacement(&mut records, b"large", record);
        counts = c;
        best = best.min(elapsed);
        std::hint::black_box(&records);
    }
    (counts, best)
}

fn print_scaling_measurement(
    n: usize,
    mode: &str,
    workload: &str,
    counts: (u64, u64),
    elapsed: Duration,
) {
    println!(
        "n={n} {mode} {workload} scanned={} probes={} total={} time={elapsed:?}",
        counts.0,
        counts.1,
        counts.0.saturating_add(counts.1)
    );
}

const NTFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::None,
};

const APFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::Canonical,
};

fn dir_entries(dir: impl AsRef<Path>) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            (name != ".ord").then_some(name)
        })
        .collect();
    out.sort();
    out
}

/// Crashes a Checkout to `to` before it changes anything.
fn crash_before_changes(f: &mut Fixture, to: &ObjectId) {
    let from = record_restore(f, to);
    fault::set(|p| *p == Point::Started);
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
}

/// Makes `dir` unlistable (`false`) or listable again (`true`).
fn set_listable(dir: &Path, listable: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if listable { 0o755 } else { 0o000 };
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(windows)]
    {
        // Everyone: deny "list folder" (RD), or drop that deny again.
        let args: &[&str] = if listable {
            &["/remove:d", "*S-1-1-0"]
        } else {
            &["/deny", "*S-1-1-0:(RD)"]
        };
        let ok = std::process::Command::new("icacls")
            .arg(dir)
            .args(args)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "icacls failed on {}", dir.display());
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (dir, listable);
}

fn run_checkout_once(
    legacy: bool,
    folding: Option<NameFolding>,
    scenario: &dyn Fn(&mut Fixture) -> Vec<CheckoutReport>,
) -> (Vec<CheckoutReport>, Vec<u8>) {
    let _guard = LegacyDropGuard::new(legacy);
    let mut f = setup();
    if let Some(folding) = folding {
        f = with_folding(f, folding);
    }
    let reports = scenario(&mut f);
    for r in &reports {
        assert!(r.rescued.is_empty() && r.rescues.is_empty(), "{r:?}");
    }
    let state = canonical_wc_state(&f);
    (reports, state)
}

fn measure_replacement(
    records: &mut WcRecords,
    path: &[u8],
    record: &WcRecord,
) -> ((u64, u64), Duration) {
    drop_probe::reset();
    let start = std::time::Instant::now();
    drop_records(records, path);
    drop_probe::note_probe();
    records.insert(path.to_vec(), record.clone());
    let elapsed = start.elapsed();
    (drop_probe::counts(), elapsed)
}

fn canonical_wc_state(f: &Fixture) -> Vec<u8> {
    let mut s = WcState::load(&f.repo).unwrap();
    s.written_ms = 0;
    for r in s.records.values_mut() {
        r.mtime_ns = 0;
        match &mut r.fingerprint {
            Some(WcFingerprint::Unix { ino, ctime_ns, .. }) => {
                *ino = 0;
                *ctime_ns = 0;
            }
            Some(WcFingerprint::Windows {
                file_index,
                creation_time_ns,
                ..
            }) => {
                *file_index = 0;
                *creation_time_ns = 0;
            }
            None => {}
        }
    }
    s.encode().unwrap()
}

/// Reopens the fixture's repository with `folding` in its config, as if
/// the probes had found a disk that compares names that way.
fn with_folding(f: Fixture, folding: NameFolding) -> Fixture {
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
    let text: String = text
        .lines()
        .map(|l| match l.split_once(" = ") {
            Some(("case_insensitive", _)) => format!("case_insensitive = {}\n", folding.case),
            Some(("normalization", _)) => {
                format!("normalization = {}\n", folding.normalization.as_str())
            }
            _ => format!("{l}\n"),
        })
        .collect();
    fs::write(&config_path, text).unwrap();
    let repo = Repo::open(&root_path, pqvcs_cli_core::repo::LockMode::Write).unwrap();
    assert_eq!(repo.config().name_folding(), folding);
    Fixture {
        _dir,
        repo,
        idx,
        device,
    }
}

#[test]
fn drop_records_scan_only_descendants_and_exact_ancestors() {
    let f = setup();
    let record = WcRecord {
        state: PathState::Normal(file(&f, b"scaling")),
        size: 7,
        mtime_ns: 8,
        fingerprint: None,
    };

    let mut one = scaling_records(&record, 10_000);
    let ((scanned, probes), _) = measure_drop(&mut one, b"large/leaf000000");
    assert_eq!((scanned, probes), (0, 2));

    let mut root = scaling_records(&record, 10_000);
    let ((scanned, probes), _) = measure_drop(&mut root, b"large");
    assert_eq!((scanned, probes), (1_000, 1_001));
}

#[test]
#[ignore]
fn drop_record_scaling_measurement() {
    let f = setup();
    let record = WcRecord {
        state: PathState::Normal(file(&f, b"scaling")),
        size: 7,
        mtime_ns: 8,
        fingerprint: None,
    };
    for n in [1_000, 10_000, 100_000] {
        for legacy in [true, false] {
            let _guard = LegacyDropGuard::new(legacy);
            let mode = if legacy { "before" } else { "after" };
            let (counts, elapsed) = measure_one_leaf(&record, n);
            print_scaling_measurement(n, mode, "one-leaf", counts, elapsed);
            let (counts, elapsed) = measure_subtree_leaves(&record, n);
            print_scaling_measurement(n, mode, "subtree-leaves(10%)", counts, elapsed);
            let (counts, elapsed) = measure_subtree_root(&record, n);
            print_scaling_measurement(n, mode, "subtree-root(10%)", counts, elapsed);
        }
    }
}

#[test]
fn drop_records_match_legacy_on_prefix_neighbors_and_arbitrary_bytes() {
    let f = setup();
    let base = fixed_wc_records(&f);
    let targets: Vec<&[u8]> = vec![b"a", b"a/b", b"ab", b"x/y", b"missing", b"a/\xffhigh"];
    for path in targets {
        let mut actual = base.clone();
        drop_records(&mut actual, path);
        let mut reference = base.clone();
        legacy_drop::drop_records(&mut reference, path);
        assert_eq!(actual, reference, "drop {path:?}");
        assert_eq!(
            serialized_records(&actual),
            serialized_records(&reference),
            "serialized drop {path:?}"
        );

        let keeps: [fn(&WcRecord) -> bool; 2] = [
            |r| matches!(r.state, PathState::Pending { wanted: None, .. }),
            |r| matches!(r.state, PathState::Unmaterialized { .. }),
        ];
        for keep in keeps {
            let mut actual = base.clone();
            drop_records_keeping(&mut actual, path, keep);
            let mut reference = base.clone();
            legacy_drop::drop_records_keeping(&mut reference, path, keep);
            assert_eq!(actual, reference, "keeping drop {path:?}");
            assert_eq!(
                serialized_records(&actual),
                serialized_records(&reference),
                "serialized keeping drop {path:?}"
            );
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn checkout_reports_and_state_match_legacy_for_prefixes_and_byte_names() {
    assert_checkout_differential(None, write_byte_path_scenario);
}

#[test]
fn checkout_reports_and_state_match_legacy_for_pending_and_obstructed_paths() {
    assert_checkout_differential(None, pending_obstructed_scenario);
}

#[test]
fn checkout_reports_and_state_match_legacy_for_resume_left_paths() {
    assert_checkout_differential(None, resume_left_scenario);
}

#[test]
fn checkout_reports_and_state_match_legacy_for_case_transitions() {
    assert_checkout_differential(Some(NTFS), case_transition_scenario);
}

#[test]
fn hfs_repository_aliases_are_not_materialized() {
    let mut f = setup();
    let mut entries = BTreeMap::new();
    let aliases = [
        ".g\u{200c}it",
        ".o\u{feff}rd",
        "d/\u{200e}.GIT",
        ".g\u{206f}i\u{202a}t",
    ];
    for alias in aliases {
        let path = format!("{alias}/file");
        entries.insert(path.into_bytes(), file(&f, b"aliased"));
        assert!(abs_path(&root(&f), alias.as_bytes()).is_none());
    }
    let ordinary = ".g\u{200c}itignore";
    entries.insert(ordinary.as_bytes().to_vec(), file(&f, b"ordinary"));
    let to = tree_of(&f, &entries);
    let report = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &report.unmaterialized),
        aliases
            .into_iter()
            .map(|alias| (alias.as_bytes().to_vec(), REPOSITORY_ALIAS.to_vec()))
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert_eq!(report.written, [ordinary.as_bytes()]);
    assert_eq!(read(&f, ordinary).as_deref(), Some(b"ordinary".as_slice()));
}

#[test]
fn hfs_control_byte_and_folded_aliases_are_not_materialized() {
    let mut f = setup();
    let git_dir = root(&f).join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    let ord_config_before = fs::read(root(&f).join(".ord/config")).unwrap();

    let mut entries = BTreeMap::new();
    let aliases = [
        ".\x01git",
        ".\x08ord",
        ".\x0egit",
        ".\x1ford",
        ".\x7fgit",
        ".\x01g\u{0131}t",
    ];
    for alias in aliases {
        let path = format!("{alias}/HEAD");
        entries.insert(path.into_bytes(), file(&f, b"overwritten"));
        assert!(abs_path(&root(&f), alias.as_bytes()).is_none());
    }
    entries.insert(b"ok.txt".to_vec(), file(&f, b"ordinary"));

    let to = tree_of(&f, &entries);
    let report = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &report.unmaterialized),
        aliases
            .into_iter()
            .map(|alias| (alias.as_bytes().to_vec(), REPOSITORY_ALIAS.to_vec()))
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert_eq!(report.written, [b"ok.txt".as_slice()]);
    assert_eq!(read(&f, "ok.txt").as_deref(), Some(b"ordinary".as_slice()));
    assert_eq!(
        fs::read(git_dir.join("HEAD")).unwrap(),
        b"ref: refs/heads/main\n"
    );
    assert_eq!(
        fs::read(root(&f).join(".ord/config")).unwrap(),
        ord_config_before
    );
}

#[test]
fn a_change_after_the_prepass_gets_its_own_rescue() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    write(&f, "b.txt", b"other");
    assert!(snap(&mut f));
    let to = with(current_flat(&f), "a.txt", Some(file(&f, b"two")));
    let to = tree_of(&f, &with(to, "b.txt", None));
    let target = root(&f).join("a.txt");
    fault::set(move |p| {
        if *p == Point::BeforeReplace(b"a.txt".to_vec()) {
            fs::write(&target, b"a late edit, longer").unwrap();
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();
    assert_eq!(r.rescues.len(), 1, "{r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"a late edit, longer"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn a_rewrite_keeping_size_and_time_after_the_prepass_is_rescued() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"two"))));
    let target = root(&f).join("a.txt");
    fault::set(move |p| {
        if *p == Point::BeforeReplace(b"a.txt".to_vec()) {
            let time = fs::metadata(&target).unwrap().modified().unwrap();
            fs::write(&target, b"six").unwrap();
            File::options()
                .write(true)
                .open(&target)
                .unwrap()
                .set_modified(time)
                .unwrap();
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();
    assert_eq!(r.rescues.len(), 1, "{r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"six"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn clash_losers_follow_the_volume_folding() {
    let nfc = "caf\u{e9}".as_bytes();
    let nfd = "cafe\u{301}".as_bytes();
    let nfc_upper = "CAF\u{c9}".as_bytes();
    let nfd_mixed = "Cafe\u{301}".as_bytes();
    // NTFS keeps canonically equivalent spellings apart.
    assert!(clash_losers(&[nfc, nfd], NTFS).is_empty());
    // `cafe\u{301}` (`e` = 0x65) sorts before `caf\u{e9}` (0xc3), so NFC loses.
    assert_eq!(clash_losers(&[nfc, nfd], APFS), BTreeSet::from([0]));
    // `CAF\u{c9}` (`A` = 0x41) sorts before `Caf...` (`a` = 0x61) and `caf...`.
    assert_eq!(
        clash_losers(&[nfc, nfc_upper, nfd_mixed, b"other"], APFS),
        BTreeSet::from([0, 2])
    );
    assert_eq!(
        clash_losers(&[nfc, nfc_upper, nfd_mixed, b"other"], NTFS),
        BTreeSet::from([0])
    );

    // `j\u{30c}` composes to `\u{1f0}`, whose uppercase expands; the
    // decomposed case pair still clashes, and `J` (0x4a) wins.
    let j_upper = "J\u{30c}".as_bytes();
    let j_lower = "j\u{30c}".as_bytes();
    let j_composed = "\u{1f0}".as_bytes();
    for folding in [NTFS, APFS] {
        assert_eq!(
            clash_losers(&[j_lower, j_upper], folding),
            BTreeSet::from([0]),
            "{folding:?}"
        );
    }
    assert_eq!(
        clash_losers(&[j_lower, j_upper, j_composed], NTFS),
        BTreeSet::from([0])
    );
    assert_eq!(
        clash_losers(&[j_lower, j_upper, j_composed], APFS),
        BTreeSet::from([0, 2])
    );
}

#[test]
fn same_entry_tells_one_entry_from_two() {
    let f = setup();
    write(&f, "a", b"same");
    write(&f, "b", b"same");
    let (a, b) = (root(&f).join("a"), root(&f).join("b"));
    assert!(same_entry(&a, &a).unwrap());
    assert!(!same_entry(&a, &root(&f).join("missing")).unwrap());
    #[cfg(unix)]
    assert!(!same_entry(&a, &b).unwrap());
    let _ = b;
}

#[test]
fn resume_reuses_the_rescue_recorded_before_a_crash() {
    let mut f = setup();
    write(&f, "a.txt", b"tracked");
    assert!(snap(&mut f));
    write(&f, "a.txt", b"local bytes");
    let to = tree_of(
        &f,
        &with(current_flat(&f), "a.txt", Some(file(&f, b"checkout"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| *p == Point::RescueRecorded);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &to).is_err());
    fault::clear();
    let rescue_ops_before = f
        .idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RESCUE)
        .count();
    assert_eq!(rescue_ops_before, 1);
    let recorded = f
        .idx
        .ops()
        .iter()
        .find(|op| op.op_type == op_type::RESCUE)
        .and_then(|op| op.created.first())
        .cloned()
        .unwrap();

    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();

    let rescue_ops_after = f
        .idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RESCUE)
        .count();
    assert_eq!(
        rescue_ops_after, rescue_ops_before,
        "recovery must not append a duplicate rescue operation"
    );
    assert_eq!(content_in(&f, &recorded, "a.txt").unwrap(), b"local bytes");
    // Resume is conservative for content that is neither side: it leaves
    // the file for the following snapshot instead of rewriting or
    // duplicating the rescue. The bytes remain reachable in the recorded
    // rescue above.
    assert!(report.rescues.is_empty(), "{report:?}");
    assert!(report.left.contains(&b"a.txt".to_vec()), "{report:?}");
    assert_eq!(read(&f, "a.txt").unwrap(), b"local bytes");
    assert!(!marker_path(&f.repo).exists());
}
