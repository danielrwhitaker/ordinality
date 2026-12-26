use super::dir_cache::{checkout_probe, DirCache};
use super::*;
use crate::wc::portable::Normalization;
use crate::wc::test_support::{
    assert_no_temp_files, blob, current_tree, file, go, read, record_restore, root, setup,
    snap_changed as snap, write,
};
use pqvcs_cli_core::ops::test_support::Fixture;
use std::{cell::Cell, rc::Rc};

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

#[test]
fn repeating_a_rescue_for_the_same_tree_reuses_its_operation() {
    let mut f = setup();
    write(&f, "a.txt", b"tracked");
    assert!(snap(&mut f));
    let state = WcState::load(&f.repo).unwrap();
    let from = current_tree(&f);
    let parent = rescue_parent(&f.repo, &f.idx).unwrap();
    let entry = file(&f, b"local bytes");
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        state,
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        true,
        None,
    )
    .unwrap();
    let items = vec![(b"a.txt".to_vec(), entry)];

    ctx.rescue(items.clone()).unwrap();
    ctx.rescue(items).unwrap();
    let report = ctx.report.clone();
    drop(ctx);

    let rescues: Vec<_> = f
        .idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RESCUE)
        .collect();
    assert_eq!(rescues.len(), 1, "duplicate rescue operation appended");
    assert_eq!(report.rescues.len(), 2);
    assert_eq!(report.rescues[0].op, report.rescues[1].op);
    assert_eq!(report.rescues[0].revision, report.rescues[1].revision);
}

#[test]
fn resumed_checkout_flushes_directories_of_already_visible_writes_and_removals() {
    let mut f = setup();
    write(&f, "keep_dir/old.txt", b"old");
    write(&f, "gone/sub/removed.txt", b"bye");
    assert!(snap(&mut f));
    // An untracked sibling keeps `keep_dir` present while `gone/sub` and
    // `gone` will be pruned as empty directories.
    write(&f, "keep_dir/.keep", b"keep");

    let mut map = current_flat(&f);
    map.remove(b"keep_dir/old.txt".as_slice());
    map.remove(b"gone/sub/removed.txt".as_slice());
    let map = with(map, "docs/nested/new.txt", Some(file(&f, b"new")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    // Stop right after the last planned path finishes, before Step 5's
    // directory flush, WC_State save, and marker removal.
    fault::set(|p| *p == Point::PathDone(3));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert!(root(&f).join("docs/nested/new.txt").exists());
    assert!(!root(&f).join("keep_dir/old.txt").exists());
    assert!(!root(&f).join("gone").exists());

    pqvcs_cli_core::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(report.written.is_empty());
    assert!(report.removed.is_empty());
    assert!(!marker_path(&f.repo).exists());

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 3,
        "resume must flush .ord for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let marker_flush = ord_flushes[0];
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    for expected in [
        root(&f),
        root(&f).join("keep_dir"),
        root(&f).join("docs"),
        root(&f).join("docs/nested"),
    ] {
        let position = flushed.iter().position(|dir| *dir == expected);
        assert!(
            position.is_some_and(|position| marker_flush < position && position < state_flush),
            "{expected:?} was not flushed between marker barrier and WC_State on resume: {flushed:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn resumed_checkout_succeeds_beneath_unchanged_search_only_ancestor() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = with_folding(setup(), NameFolding::default());
    write(&f, "private/docs/notes.txt", b"old");
    assert!(snap(&mut f));

    let map = with(
        current_flat(&f),
        "private/docs/notes.txt",
        Some(file(&f, b"new")),
    );
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    let private = root(&f).join("private");
    let docs = private.join("docs");
    fs::set_permissions(&docs, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o100)).unwrap();
    if File::open(&private).is_ok() {
        // Running as root: permissions don't block opening `private`.
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    // Stop right after replacing `private/docs/notes.txt`, before Step 5's
    // directory flush, WC_State save, and marker removal.
    fault::set(|p| *p == Point::PathDone(1));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(
        read(&f, "private/docs/notes.txt").unwrap(),
        b"new",
        "{crashed:?}"
    );

    pqvcs_cli_core::repo::dir_flush_log::take();
    let resumed = resume_report(&f.repo, &mut f.idx, &f.device);
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    let report = resumed.unwrap().unwrap();
    assert!(report.written.is_empty());
    assert!(report.removed.is_empty());
    assert!(!marker_path(&f.repo).exists());

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 3,
        "resume must flush .ord for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    let docs_flush = flushed.iter().position(|dir| dir == &docs);
    assert!(
        docs_flush.is_some_and(|position| position < state_flush),
        "{docs:?} was not flushed before WC_State on resume: {flushed:?}"
    );
    assert!(
        !flushed.contains(&private),
        "unchanged search-only ancestor {private:?} should not be flushed: {flushed:?}"
    );
}

#[cfg(unix)]
#[test]
fn resumed_checkout_fails_closed_when_changed_parent_is_unreadable() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = with_folding(setup(), NameFolding::default());
    write(&f, "private/keep.txt", b"keep");
    assert!(snap(&mut f));

    let map = with(
        current_flat(&f),
        "private/sub/new.txt",
        Some(file(&f, b"new")),
    );
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    let private = root(&f).join("private");
    // Write+execute without read: creating `private/sub` mutates `private`,
    // so `flush_dir(&private)` must fail closed until read access returns.
    fs::set_permissions(&private, fs::Permissions::from_mode(0o300)).unwrap();
    if File::open(&private).is_ok() {
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    fault::set(|p| *p == Point::PathDone(1));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(
        read(&f, "private/sub/new.txt").as_deref(),
        Some(b"new".as_slice()),
        "{crashed:?}"
    );

    let blocked = resume_report(&f.repo, &mut f.idx, &f.device);
    let still_marked = marker_path(&f.repo).exists();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        matches!(
            blocked,
            Err(CliError::Io { ref path, ref source })
                if path == &private && source.kind() == io::ErrorKind::PermissionDenied
        ),
        "expected PermissionDenied flushing changed parent {private:?}, got {blocked:?}"
    );
    assert!(still_marked, "marker must remain when barrier fails");

    pqvcs_cli_core::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(report.written.is_empty());
    assert!(!marker_path(&f.repo).exists());
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 3,
        "resume must flush .ord for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    for expected in [private.clone(), private.join("sub")] {
        let position = flushed.iter().position(|dir| *dir == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State on retry: {flushed:?}"
        );
    }
}

#[test]
fn resumed_checkout_flushes_parent_of_directory_recreated_after_plan() {
    let mut f = setup();
    write(&f, "first.txt", b"old");
    write(&f, "dir/keep.txt", b"keep");
    assert!(snap(&mut f));
    // `dir/sub` already exists when `planned_dirty_dirs` runs, so `dir` is
    // not initially planned as dirty.
    let dir = root(&f).join("dir");
    let sub = dir.join("sub");
    fs::create_dir(&sub).unwrap();

    let map = with(current_flat(&f), "first.txt", None);
    let map = with(map, "dir/sub/new.txt", Some(file(&f, b"child")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    // After the first mutation finishes (so `planned_dirty_dirs` already ran
    // and before the cross-depth write wave stages `dir/sub/new.txt`), remove
    // the empty `dir/sub` so `make_parents` must recreate it, then stop after
    // `dir/sub/new.txt` is written and before Step 5 flushes.
    let sub_for_hook = sub.clone();
    fault::set(move |p| match p {
        Point::PathDone(1) => {
            fs::remove_dir(&sub_for_hook).unwrap();
            false
        }
        Point::PathDone(2) => true,
        _ => false,
    });
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(read(&f, "dir/sub/new.txt").unwrap(), b"child");

    pqvcs_cli_core::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(report.written.is_empty());
    assert!(report.removed.is_empty());
    assert!(!marker_path(&f.repo).exists());

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, d)| (d == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 3,
        "resume must flush .ord for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    for expected in [root(&f), dir, sub] {
        let position = flushed.iter().position(|d| *d == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State on resume: {flushed:?}"
        );
    }
}

#[test]
fn resume_finishes_a_checkout_a_crash_stopped() {
    let mut f = setup();
    write(&f, "a", b"1");
    write(&f, "b", b"2");
    write(&f, "c", b"3");
    assert!(snap(&mut f));
    let map = with(current_flat(&f), "a", Some(file(&f, b"10")));
    let map = with(map, "b", Some(file(&f, b"20")));
    let map = with(map, "c", None);
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);
    fault::set(|p| *p == Point::PathDone(2));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    // A path the user changed meanwhile is left for the Snapshot.
    write(&f, "b", b"the user's");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.left, vec![b"b".to_vec()]);
    assert!(r.rescues.is_empty());
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "a").unwrap(), b"10");
    assert!(read(&f, "c").is_none());
    assert_eq!(read(&f, "b").unwrap(), b"the user's");
    assert!(snap(&mut f));
    assert_eq!(
        content_in(
            &f,
            &View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap())
                .unwrap()
                .working_copy,
            "b"
        )
        .unwrap(),
        b"the user's"
    );
}

#[test]
fn fault_points_fire_in_order() {
    let mut f = setup();
    write(&f, "a", b"1");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "a", Some(file(&f, b"2"))));
    let seen = Rc::new(Cell::new(0u32));
    let s = Rc::clone(&seen);
    fault::set(move |p| {
        let bit = match p {
            Point::MarkerWritten => 1,
            Point::Started => 2,
            Point::BeforeReplace(_) => 4,
            Point::PathDone(_) => 8,
            Point::RescueRecorded => 16,
            Point::TempCreated(_) => 32,
            Point::RetryWait(_) => 0,
        };
        s.set(s.get() | bit);
        false
    });
    go(&mut f, &to);
    fault::clear();
    assert_eq!(seen.get(), 1 | 2 | 4 | 8 | 32);
}

#[cfg(unix)]
#[test]
fn a_symlinked_parent_is_replaced_never_written_through() {
    let mut f = setup();
    let outside = root(&f).with_extension("outside");
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, root(&f).join("link")).unwrap();
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "link/x", Some(file(&f, b"inside"))),
    );
    let r = go(&mut f, &to);
    assert!(!outside.join("x").exists(), "wrote through a link");
    let meta = fs::symlink_metadata(root(&f).join("link")).unwrap();
    assert!(is_real_dir(&meta));
    assert_eq!(read(&f, "link/x").unwrap(), b"inside");
    assert!(r.rescues.is_empty(), "the link was recorded: {r:?}");
    fs::remove_dir_all(&outside).unwrap();
}

#[test]
fn marker_text_round_trips() {
    let a = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"a");
    let b = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"b");
    let text = format!("from = {}\nto = {}\n", a.render(), b.render());
    assert_eq!(
        parse_marker(text.as_bytes()),
        Some(Marker {
            from: a.clone(),
            to: b.clone(),
            nonce: None,
            dirty: MarkerDirty::Legacy,
        })
    );
    let with_nonce = format!(
        "from = {}\nto = {}\nnonce = 0123456789abcdef\n",
        a.render(),
        b.render()
    );
    assert_eq!(
        parse_marker(with_nonce.as_bytes()),
        Some(Marker {
            from: a.clone(),
            to: b.clone(),
            nonce: Some("0123456789abcdef".to_string()),
            dirty: MarkerDirty::Legacy,
        })
    );
    let pending = Marker {
        from: a.clone(),
        to: b.clone(),
        nonce: Some("0123456789abcdef".to_string()),
        dirty: MarkerDirty::Pending,
    };
    assert_eq!(
        parse_marker(format_marker(&pending).as_bytes()),
        Some(pending)
    );
    let planned = Marker {
        from: a.clone(),
        to: b.clone(),
        nonce: Some("0123456789abcdef".to_string()),
        dirty: MarkerDirty::Planned(BTreeSet::from([
            Vec::new(),
            b"private/docs".to_vec(),
            b"nonutf8/\xff/dir".to_vec(),
        ])),
    };
    assert_eq!(
        parse_marker(format_marker(&planned).as_bytes()),
        Some(planned)
    );
    let escape_dir = format!(
        "from = {}\nto = {}\ndirty = planned\ndir = {}\n",
        a.render(),
        b.render(),
        hex::encode(b"../escape")
    );
    assert_eq!(parse_marker(escape_dir.as_bytes()), None);
    assert_eq!(parse_marker(b"from = x\nto = y\n"), None);
    let no_newline = format!("from = {}\nto = {}", a.render(), b.render());
    assert_eq!(parse_marker(no_newline.as_bytes()), None);
}

#[test]
fn link_targets_naming_tree_directories() {
    let mut f = setup();
    let map = with(BTreeMap::new(), "d/e/f", Some(file(&f, b"x")));
    let to = tree_of(&f, &map);
    let from = current_tree(&f);
    let old = WcState::default();
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        old,
        parent,
        &from,
        &to,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    assert!(ctx.link_names_dir(b"x/l", b"../d"));
    assert!(ctx.link_names_dir(b"l", b"d/e"));
    assert!(ctx.link_names_dir(b"d/l", b"e\\"));
    assert!(!ctx.link_names_dir(b"l", b"../d"));
    assert!(!ctx.link_names_dir(b"l", b"/d"));
    assert!(!ctx.link_names_dir(b"l", b"d/e/f"));
    assert!(!ctx.link_names_dir(b"l", b"C:\\d"));
    assert!(ctx.link_names_dir(b"l", b"."));
    assert!(ctx.link_names_dir(b"d/l", b".."));
    assert_eq!(
        ctx.link_names_dir(b"l", b"D/E"),
        f.repo.config().case_insensitive
    );
}

#[test]
fn temp_names_bound_multibyte_names_by_bytes() {
    let name = "\u{1F600}".repeat(62);
    assert_eq!(name.len(), 248);
    let temp = temp_path(&Path::new("dir").join(&name)).unwrap();
    let temp = temp.file_name().unwrap().to_str().unwrap();
    let prefix = temp
        .strip_prefix('.')
        .unwrap()
        .split(".ord-tmp-")
        .next()
        .unwrap();
    assert!(prefix.len() <= 64);
    assert_eq!(prefix, "\u{1F600}".repeat(16));
}

#[cfg(windows)]
#[test]
fn retry_rescues_edits_saved_while_file_was_held_open() {
    use std::cell::RefCell;
    use std::io::{Seek, SeekFrom};
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_SHARE_READ (1) | FILE_SHARE_WRITE (2), without FILE_SHARE_DELETE (4).
    const SHARE_RW: u32 = 1 | 2;

    let mut f = setup();
    write(&f, "a.txt", b"draft 1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "a.txt", Some(file(&f, b"target"))),
    );

    let handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(SHARE_RW)
        .open(root(&f).join("a.txt"))
        .unwrap();
    let held = RefCell::new(Some(handle));
    fault::set(move |p| {
        if matches!(p, Point::RetryWait(path) if path == b"a.txt")
            && let Some(mut file) = held.borrow_mut().take()
        {
            file.seek(SeekFrom::Start(0)).unwrap();
            file.set_len(0).unwrap();
            file.write_all(b"draft 2").unwrap();
            file.sync_all().unwrap();
            // Handle drops here, releasing the lock before the next retry attempt.
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();

    assert!(r.pending.is_empty(), "expected retry to succeed: {r:?}");
    assert_eq!(r.written, vec![b"a.txt".to_vec()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"target");
    assert_eq!(r.rescues.len(), 1, "draft 2 must be rescued: {r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"draft 2"
    );
    assert!(!snap(&mut f));
}

#[cfg(windows)]
#[test]
fn retry_remove_rescues_edits_saved_while_file_was_held_open() {
    use std::cell::RefCell;
    use std::io::{Seek, SeekFrom};
    use std::os::windows::fs::OpenOptionsExt;
    const SHARE_RW: u32 = 1 | 2;

    let mut f = setup();
    write(&f, "a.txt", b"draft 1");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", None));

    let handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(SHARE_RW)
        .open(root(&f).join("a.txt"))
        .unwrap();
    let held = RefCell::new(Some(handle));
    fault::set(move |p| {
        if matches!(p, Point::RetryWait(path) if path == b"a.txt")
            && let Some(mut file) = held.borrow_mut().take()
        {
            file.seek(SeekFrom::Start(0)).unwrap();
            file.set_len(0).unwrap();
            file.write_all(b"draft 2").unwrap();
            file.sync_all().unwrap();
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();

    assert!(r.pending.is_empty(), "expected retry to succeed: {r:?}");
    assert_eq!(r.removed, vec![b"a.txt".to_vec()]);
    assert!(read(&f, "a.txt").is_none());
    assert_eq!(r.rescues.len(), 1, "draft 2 must be rescued: {r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"draft 2"
    );
    assert!(!snap(&mut f));
}

#[test]
fn case_only_rename_survives_crash_and_resume() {
    // Crash before removal, unedited -> resume completes the rename.
    let mut f = setup();
    write(&f, "readme.txt", b"hello");
    assert!(snap(&mut f));
    let upper = tree_of(
        &f,
        &with(BTreeMap::new(), "README.txt", Some(file(&f, b"hello"))),
    );
    let from = record_restore(&mut f, &upper);
    fault::set(|p| *p == Point::Started);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &upper).is_err());
    fault::clear();
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.is_empty());
    assert_eq!(dir_entries(root(&f)), vec!["README.txt"]);
    assert_eq!(read(&f, "README.txt").unwrap(), b"hello");
    assert!(!snap(&mut f));

    // Crash after removal (PathDone(1)) -> resume writes the new spelling.
    let lower = tree_of(
        &f,
        &with(BTreeMap::new(), "readme.txt", Some(file(&f, b"hello"))),
    );
    let from = record_restore(&mut f, &lower);
    fault::set(|p| *p == Point::PathDone(1));
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &lower).is_err());
    fault::clear();
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.is_empty());
    assert_eq!(dir_entries(root(&f)), vec!["readme.txt"]);
    assert_eq!(read(&f, "readme.txt").unwrap(), b"hello");
    assert!(!snap(&mut f));

    // Crash before removal, user edits source spelling -> resume leaves edit intact.
    let from = record_restore(&mut f, &upper);
    fault::set(|p| *p == Point::Started);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &upper).is_err());
    fault::clear();
    write(&f, "readme.txt", b"edited");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.contains(&b"readme.txt".to_vec()));
    if f.repo.config().case_insensitive {
        assert_eq!(dir_entries(root(&f)), vec!["readme.txt"]);
    }
    assert_eq!(read(&f, "readme.txt").unwrap(), b"edited");
}

#[test]
fn resume_leaves_edited_parent_file_blocking_target_directory() {
    let mut f = setup();
    write(&f, "config", b"v1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(BTreeMap::new(), "config/defaults", Some(file(&f, b"d1"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| *p == Point::Started);
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());

    // User edits the blocking parent file while checkout is interrupted.
    write(&f, "config", b"user edit");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(
        r.rescues.is_empty(),
        "edited parent must not be rescued: {r:?}"
    );
    assert!(r.left.contains(&b"config".to_vec()));
    assert!(r.left.contains(&b"config/defaults".to_vec()));
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "config").unwrap(), b"user edit");
    assert!(snap(&mut f));
    assert_eq!(
        content_in(
            &f,
            &View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap())
                .unwrap()
                .working_copy,
            "config"
        )
        .unwrap(),
        b"user edit"
    );
}

#[test]
fn resume_cleans_abandoned_temp_file_without_touching_unrelated_files() {
    let mut f = setup();
    write(&f, "config.toml", b"old");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "config.toml", Some(file(&f, b"new"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| matches!(p, Point::TempCreated(path) if path == b"config.toml"));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());

    let temps_before: Vec<String> = dir_entries(root(&f))
        .into_iter()
        .filter(|n| n.contains(".ord-tmp-"))
        .collect();
    assert_eq!(
        temps_before.len(),
        1,
        "expected abandoned temp file: {temps_before:?}"
    );

    // An unrelated file with a different nonce and a user backup that adds
    // a suffix to our own temp name must both be preserved by recovery.
    write(&f, ".other.ord-tmp-0000000000000000-1", b"keep");
    let backup = format!("{}.bak", temps_before[0]);
    write(&f, &backup, b"user backup");

    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.written, vec![b"config.toml".to_vec()]);
    assert_eq!(read(&f, "config.toml").unwrap(), b"new");
    assert_eq!(
        read(&f, ".other.ord-tmp-0000000000000000-1").unwrap(),
        b"keep"
    );
    assert_eq!(read(&f, &backup).unwrap(), b"user backup");
    assert!(
        !root(&f).join(&temps_before[0]).exists(),
        "abandoned temp file {} was not cleaned up",
        temps_before[0]
    );
    fs::remove_file(root(&f).join(".other.ord-tmp-0000000000000000-1")).unwrap();
    fs::remove_file(root(&f).join(&backup)).unwrap();
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Nested file-to-directory replacement must not fail temp cleanup when
    // the source file still blocks the nested target directory.
    write(&f, "nest", b"file");
    assert!(snap(&mut f));
    let nested = tree_of(
        &f,
        &with(BTreeMap::new(), "nest/sub/leaf.txt", Some(file(&f, b"ok"))),
    );
    let from = record_restore(&mut f, &nested);
    fault::set(|p| *p == Point::Started);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &nested).is_err());
    fault::clear();
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.written, vec![b"nest/sub/leaf.txt".to_vec()]);
    assert_eq!(read(&f, "nest/sub/leaf.txt").unwrap(), b"ok");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), nested);
}

#[test]
fn resume_skips_an_unlistable_directory_it_never_stages_into() {
    let mut f = setup();
    write(&f, "private/a", b"a");
    write(&f, "notes.txt", b"old");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "notes.txt", Some(file(&f, b"new"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| matches!(p, Point::TempCreated(path) if path == b"notes.txt"));
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &to).is_err());
    fault::clear();
    let private = root(&f).join("private");
    set_listable(&private, false);
    if fs::read_dir(&private).is_ok() {
        // Running as root: permissions don't stop listing, nothing to test.
        set_listable(&private, true);
        return;
    }
    let r = resume_report(&f.repo, &mut f.idx, &f.device);
    set_listable(&private, true);
    let r = r.unwrap().unwrap();
    assert_eq!(r.written, vec![b"notes.txt".to_vec()]);
    assert!(r.left.is_empty(), "{r:?}");
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "notes.txt").unwrap(), b"new");
    assert_eq!(read(&f, "private/a").unwrap(), b"a");
    assert_no_temp_files(&root(&f));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // A directory the write plan stages into must be listed: recovery
    // stops until it can check it for abandoned temp files.
    let to = tree_of(
        &f,
        &with(current_flat(&f), "private/a", Some(file(&f, b"a2"))),
    );
    crash_before_changes(&mut f, &to);
    set_listable(&private, false);
    let blocked = resume_report(&f.repo, &mut f.idx, &f.device);
    set_listable(&private, true);
    assert!(blocked.is_err(), "{blocked:?}");
    assert!(marker_path(&f.repo).exists());
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.written, vec![b"private/a".to_vec()]);
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "private/a").unwrap(), b"a2");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn link_names_dir_ignores_case_clash_loser_directories() {
    let mut f = setup();
    // Winning file `Docs` clashes with losing directory `docs/index`.
    let map = with(BTreeMap::new(), "Docs", Some(file(&f, b"file")));
    let map = with(map, "docs/index", Some(file(&f, b"dir leaf")));
    let to = tree_of(&f, &map);
    let from = current_tree(&f);
    let mut cache = TreeCache::new(f.repo.store());
    let to_root = cache.load(&to).unwrap();
    let mut plan = Plan::default();
    plan_and_diff_trees(
        &mut cache,
        None,
        &to_root,
        b"",
        0,
        NTFS,
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut plan,
    )
    .unwrap();
    let parent = f.idx.ops()[0].output_view.clone();
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &to,
        plan.unmat.keys().cloned().collect(),
        cache,
        false,
        None,
    )
    .unwrap();
    assert!(plan.unmat.contains_key(b"docs".as_slice()));
    assert!(!ctx.link_names_dir(b"l", b"DOCS"));
    assert!(!ctx.link_names_dir(b"l", b"docs"));
    drop(ctx);

    // Reverse: winning directory `Docs/index` clashes with losing file `docs`.
    let map = with(BTreeMap::new(), "Docs/index", Some(file(&f, b"dir leaf")));
    let map = with(map, "docs", Some(file(&f, b"file")));
    let to2 = tree_of(&f, &map);
    let mut cache2 = TreeCache::new(f.repo.store());
    let to_root2 = cache2.load(&to2).unwrap();
    let mut plan2 = Plan::default();
    plan_and_diff_trees(
        &mut cache2,
        None,
        &to_root2,
        b"",
        0,
        NTFS,
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut plan2,
    )
    .unwrap();
    let parent2 = f.idx.ops()[0].output_view.clone();
    let mut ctx2 = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent2,
        &from,
        &to2,
        plan2.unmat.keys().cloned().collect(),
        cache2,
        false,
        None,
    )
    .unwrap();
    assert!(plan2.unmat.contains_key(b"docs".as_slice()));
    assert_eq!(
        ctx2.link_names_dir(b"l", b"DOCS"),
        f.repo.config().case_insensitive
    );
    assert!(ctx2.link_names_dir(b"l", b"Docs"));
}

#[test]
fn plan_tree_reads_each_changed_directory_once_and_skips_unchanged_subtrees() {
    use std::cell::RefCell;

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: RefCell<Vec<ObjectId>>,
    }
    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = pqvcs_kernel::store::MemoryStore::new(pqvcs_kernel::hash::HashAlgorithm::Sha384);
    let mk_file = |content: &[u8]| {
        let blob = pqvcs_kernel::object::Blob {
            content: content.to_vec(),
        };
        Entry {
            kind: EntryKind::File,
            target: store.put(&blob.encode().unwrap()).unwrap(),
        }
    };

    let mut from_map = BTreeMap::new();
    for d in 0..20 {
        for f in 0..5 {
            let p = format!("pkg_{d:02}/sub/f_{f:02}.txt").into_bytes();
            from_map.insert(p.clone(), mk_file(&p));
        }
    }
    let from_id = build_tree(&store, &from_map).unwrap();

    let mut to_map = from_map.clone();
    to_map.insert(b"pkg_00/sub/f_00.txt".to_vec(), mk_file(b"edited"));
    let to_id = build_tree(&store, &to_map).unwrap();

    let counting = CountingStore {
        inner: &store,
        gets: RefCell::new(Vec::new()),
    };
    let mut cache = TreeCache::new(&counting);
    let to_root = cache.load(&to_id).unwrap();
    let from_root = cache.load(&from_id).unwrap();
    let mut plan = Plan::default();
    plan_and_diff_trees(
        &mut cache,
        Some(&from_root),
        &to_root,
        b"",
        0,
        NameFolding::default(),
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut plan,
    )
    .unwrap();
    assert_eq!(plan.wanted.len(), 1);
    assert_eq!(plan.diff.len(), 1);

    let gets = counting.gets.borrow();
    let unique: HashSet<ObjectId> = gets.iter().cloned().collect();
    assert_eq!(
        gets.len(),
        unique.len(),
        "no object should be read more than once across plan_tree and diff_trees_with"
    );
    // At most: to_root, from_root, to pkg_00, from pkg_00, to pkg_00/sub, from pkg_00/sub, edited blob (7 reads).
    assert!(
        gets.len() <= 7,
        "unchanged sibling subtrees must not be read (got {} reads)",
        gets.len()
    );
}

#[test]
fn put_path_removes_descendants_and_ancestors_without_touching_neighbors() {
    let mk = |tag: &[u8]| Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, tag),
    };
    let mut map = BTreeMap::new();
    map.insert(b"a-1".to_vec(), mk(b"a-1"));
    map.insert(b"a.txt".to_vec(), mk(b"a.txt"));
    map.insert(b"a/x".to_vec(), mk(b"ax"));
    map.insert(b"a/y/z".to_vec(), mk(b"ayz"));
    map.insert(b"a0".to_vec(), mk(b"a0"));

    put_path(&mut map, b"a".to_vec(), mk(b"file-a"));
    assert_eq!(map.get(b"a".as_slice()), Some(&mk(b"file-a")));
    assert!(!map.contains_key(b"a/x".as_slice()));
    assert!(!map.contains_key(b"a/y/z".as_slice()));
    assert!(map.contains_key(b"a-1".as_slice()));
    assert!(map.contains_key(b"a.txt".as_slice()));
    assert!(map.contains_key(b"a0".as_slice()));

    put_path(&mut map, b"a/new".to_vec(), mk(b"anew"));
    assert!(!map.contains_key(b"a".as_slice()));
    assert_eq!(map.get(b"a/new".as_slice()), Some(&mk(b"anew")));
}

#[test]
fn batched_checkout_cleans_up_unused_temps_on_mid_batch_fault_and_flushes_dirty_dirs() {
    let mut f = setup();
    let paths = [
        "d1/a.txt", "d1/b.txt", "d2/c.txt", "d2/d.txt", "d3/e.txt", "d3/f.txt",
    ];
    for p in paths {
        write(&f, p, b"v1");
    }
    assert!(snap(&mut f));

    let mut map = current_flat(&f);
    for p in paths {
        map = with(map, p, Some(file(&f, format!("v2-{p}").as_bytes())));
    }
    let to_v2 = tree_of(&f, &map);
    let from = record_restore(&mut f, &to_v2);

    // Mid-batch fault at BeforeReplace on the 3rd file of a 6-file same-depth batch:
    // its own temp and all remaining unused staged temps must be cleaned up immediately.
    fault::set(|p| matches!(p, Point::BeforeReplace(path) if path == b"d2/c.txt"));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to_v2);
    fault::clear();
    assert!(crashed.is_err());
    assert_no_temp_files(&root(&f));
    assert_eq!(read(&f, "d1/a.txt").unwrap(), b"v2-d1/a.txt");
    assert_eq!(read(&f, "d1/b.txt").unwrap(), b"v2-d1/b.txt");
    assert_eq!(read(&f, "d2/c.txt").unwrap(), b"v1");

    // Resuming finishes the remaining files and flushes all dirty directories before WC_State.
    pqvcs_cli_core::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(
        report.written,
        vec![
            b"d2/c.txt".to_vec(),
            b"d2/d.txt".to_vec(),
            b"d3/e.txt".to_vec(),
            b"d3/f.txt".to_vec(),
        ]
    );
    assert_no_temp_files(&root(&f));
    for p in paths {
        assert_eq!(read(&f, p).unwrap(), format!("v2-{p}").as_bytes());
    }
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, d)| (d == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 3,
        "resume must flush .ord for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    for expected in [
        root(&f).join("d1"),
        root(&f).join("d2"),
        root(&f).join("d3"),
    ] {
        let position = flushed.iter().position(|d| *d == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State on resume: {flushed:?}"
        );
    }

    // Mid-batch fault at TempCreated on the 3rd file: only that file's abandoned temp
    // remains for recovery, while unused staged temps for later files are cleaned up.
    let mut map3 = current_flat(&f);
    for p in paths {
        map3 = with(map3, p, Some(file(&f, format!("v3-{p}").as_bytes())));
    }
    let to_v3 = tree_of(&f, &map3);
    let from3 = record_restore(&mut f, &to_v3);
    fault::set(|p| matches!(p, Point::TempCreated(path) if path == b"d2/c.txt"));
    let crashed3 = checkout(&f.repo, &mut f.idx, &f.device, &from3, &to_v3);
    fault::clear();
    assert!(crashed3.is_err());

    let d2_temps: Vec<String> = dir_entries(root(&f).join("d2"))
        .into_iter()
        .filter(|n| n.contains(".ord-tmp-"))
        .collect();
    let d3_temps: Vec<String> = dir_entries(root(&f).join("d3"))
        .into_iter()
        .filter(|n| n.contains(".ord-tmp-"))
        .collect();
    assert_eq!(
        d2_temps.len(),
        1,
        "expected only d2/c.txt abandoned temp in d2: {d2_temps:?}"
    );
    assert!(
        d2_temps[0].starts_with(".c.txt.ord-tmp-"),
        "unexpected temp in d2: {d2_temps:?}"
    );
    assert!(
        d3_temps.is_empty(),
        "unused temps in d3 should be cleaned up on mid-batch fault: {d3_temps:?}"
    );

    let report3 = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(report3.written.len(), 4);
    assert_no_temp_files(&root(&f));
    for p in paths {
        assert_eq!(read(&f, p).unwrap(), format!("v3-{p}").as_bytes());
    }
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to_v3);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_syncfs_batches_writes_and_dirty_dirs_into_two_barriers() {
    let mut f = setup();
    let mut map = current_flat(&f);
    // 80 same-depth files across 16 subdirectories (>= WRITE_BATCH_SIZE and
    // >= LINUX_SYNCFS_WRITE_THRESHOLD, with 17 surviving dirty dirs >=
    // LINUX_SYNCFS_DIR_THRESHOLD) should stage in a single byte-bounded wave
    // and require only 2 syncfs calls: one pre-rename barrier and one
    // dirty-directory barrier.
    let mut paths = Vec::new();
    for d in 0..super::sync::LINUX_SYNCFS_DIR_THRESHOLD {
        for i in 0..5 {
            let p = format!("d{d:02}/file{i:02}.txt");
            map = with(map, &p, Some(file(&f, format!("payload-{p}").as_bytes())));
            paths.push(p);
        }
    }
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    super::sync::syncfs_hook::reset();
    checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
    let calls = super::sync::syncfs_hook::take_count();
    assert_eq!(
        calls, 2,
        "expected exactly 2 syncfs barriers (pre-rename + dirty dirs), got {calls}"
    );
    assert_no_temp_files(&root(&f));
    for p in &paths {
        assert_eq!(read(&f, p).unwrap(), format!("payload-{p}").as_bytes());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_syncfs_enosys_and_eperm_fall_back_to_sync_all() {
    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ] {
        let mut f = setup();
        let mut map = current_flat(&f);
        let mut paths = Vec::new();
        // Include depth-1 files (> WRITE_BATCH_SIZE) and depth-2 files across
        // LINUX_SYNCFS_DIR_THRESHOLD subdirectories so fallback covers the
        // in-progress wave, subsequent depth batches, and flush_dirty_dirs()
        // without re-invoking syncfs.
        for i in 0..70 {
            let p = format!("top{i:02}.txt");
            map = with(map, &p, Some(file(&f, format!("v1-{p}").as_bytes())));
            paths.push(p);
        }
        for d in 0..super::sync::LINUX_SYNCFS_DIR_THRESHOLD {
            for name in ["keep.txt", "drop.txt"] {
                let p = format!("sub{d:02}/{name}");
                map = with(map, &p, Some(file(&f, format!("v1-{p}").as_bytes())));
                paths.push(p);
            }
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        super::sync::syncfs_hook::fail_on_call_errno(0, errno);
        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        assert_eq!(
            super::sync::syncfs_hook::take_count(),
            1,
            "syncfs should be disabled for the rest of the checkout after errno {errno}"
        );
        assert_no_temp_files(&root(&f));
        for p in &paths {
            assert_eq!(read(&f, p).unwrap(), format!("v1-{p}").as_bytes());
        }

        // Also test fallback when the first syncfs call happens in flush_dirty_dirs()
        // during a removals-only checkout with >= LINUX_SYNCFS_DIR_THRESHOLD
        // surviving dirty directories.
        let mut kept_map = current_flat(&f);
        let mut removed_paths = Vec::new();
        for d in 0..super::sync::LINUX_SYNCFS_DIR_THRESHOLD {
            let p = format!("sub{d:02}/drop.txt");
            kept_map = with(kept_map, &p, None);
            removed_paths.push(p);
        }
        let rm_to = tree_of(&f, &kept_map);
        let from_rm = record_restore(&mut f, &rm_to);
        super::sync::syncfs_hook::fail_on_call_errno(0, errno);
        checkout(&f.repo, &mut f.idx, &f.device, &from_rm, &rm_to).unwrap();
        assert_eq!(super::sync::syncfs_hook::take_count(), 1);
        assert_no_temp_files(&root(&f));
        for p in &removed_paths {
            assert!(!root(&f).join(p).exists(), "{p} should have been removed");
        }
    }
}

#[test]
fn resume_replaces_case_renamed_parent_file_with_directory() {
    // Unchanged blocker: recovery removes `CONFIG` and writes
    // `config/defaults`.
    let mut f = setup();
    if !f.repo.config().case_insensitive {
        return;
    }
    write(&f, "CONFIG", b"v1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(BTreeMap::new(), "config/defaults", Some(file(&f, b"d1"))),
    );
    crash_before_changes(&mut f, &to);
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.is_empty(), "{r:?}");
    assert!(r.rescues.is_empty(), "{r:?}");
    assert_eq!(r.removed, vec![b"CONFIG".to_vec()]);
    assert_eq!(r.written, vec![b"config/defaults".to_vec()]);
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(dir_entries(root(&f)), vec!["config"]);
    assert_eq!(read(&f, "config/defaults").unwrap(), b"d1");
    assert_no_temp_files(&root(&f));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Edited blocker: recovery leaves both the edit and the write.
    let mut f = setup();
    write(&f, "CONFIG", b"v1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(BTreeMap::new(), "config/defaults", Some(file(&f, b"d1"))),
    );
    crash_before_changes(&mut f, &to);
    write(&f, "CONFIG", b"user edit");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.rescues.is_empty(), "{r:?}");
    assert!(r.removed.is_empty(), "{r:?}");
    assert!(r.written.is_empty(), "{r:?}");
    assert!(r.left.contains(&b"CONFIG".to_vec()));
    assert!(r.left.contains(&b"config/defaults".to_vec()));
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(dir_entries(root(&f)), vec!["CONFIG"]);
    assert_eq!(read(&f, "CONFIG").unwrap(), b"user edit");
    assert!(snap(&mut f));
    let wc = View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap())
        .unwrap()
        .working_copy;
    assert_eq!(content_in(&f, &wc, "CONFIG").unwrap(), b"user edit");
}

#[test]
fn checkout_flushes_changed_working_tree_directories_before_committing() {
    let mut f = setup();
    write(&f, "dir/old.txt", b"old");
    assert!(snap(&mut f));
    // An untracked sibling keeps `dir` present, so its changed directory
    // entry must itself be flushed rather than only its parent.
    write(&f, "dir/.keep", b"keep");
    let mut map = current_flat(&f);
    map.remove(b"dir/old.txt".as_slice());
    let map = with(map, "new/nested.txt", Some(file(&f, b"new")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);
    pqvcs_cli_core::repo::dir_flush_log::take();

    checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 2,
        "WC_State and marker removal must flush .ord: {flushed:?}"
    );
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    for expected in [root(&f), root(&f).join("dir"), root(&f).join("new")] {
        let position = flushed.iter().position(|dir| *dir == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State: {flushed:?}"
        );
    }
}

#[test]
fn make_parents_handles_ancestor_aliases_across_ntfs_apfs_and_hfsx() {
    const HFSX: NameFolding = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };
    // Test both empty and non-empty wrong-case / normalization-alias
    // ancestor directories using NTFS, APFS, and HFSX NameFolding fixtures.
    let cases: [(&str, NameFolding, &str, &str); 3] = [
        ("ntfs-case", NTFS, "Dir", "dir"),
        ("apfs-nfd", APFS, "Caf\u{00e9}", "cafe\u{0301}"),
        ("hfsx-nfd", HFSX, "Caf\u{00e9}", "Cafe\u{0301}"),
    ];
    for (label, folding, old_dir, new_dir) in cases {
        let mut f = with_folding(setup(), folding);
        let old_file = format!("{old_dir}/file.txt");
        let new_file = format!("{new_dir}/file.txt");
        write(&f, &old_file, b"v1");
        assert!(snap(&mut f), "{label}");

        let on_disk_aliases =
            same_entry(&root(&f).join(old_dir), &root(&f).join(new_dir)).unwrap_or(false);

        // 1) Empty alias ancestor directory: checkout renames `old_dir/file.txt`
        //    to `new_dir/file.txt`. On a volume that aliases the two spellings,
        //    `make_parents` clears the empty wrong-spelling directory and creates
        //    `new_dir` with the target spelling.
        let mut map = current_flat(&f);
        let old_entry = map.remove(old_file.as_bytes()).unwrap();
        map.insert(new_file.as_bytes().to_vec(), old_entry.clone());
        let to = tree_of(&f, &map);
        let r = go(&mut f, &to);
        assert!(r.unmaterialized.is_empty(), "{label}: {r:?}");
        assert_eq!(read(&f, &new_file).unwrap(), b"v1", "{label}");
        let listed: Vec<Vec<u8>> = fs::read_dir(root(&f))
            .unwrap()
            .filter_map(|e| os_bytes(&e.unwrap().file_name()))
            .collect();
        assert!(
            listed.iter().any(|n| n.as_slice() == new_dir.as_bytes()),
            "{label}: expected {new_dir:?} on disk, got {listed:?}"
        );

        // 2) Non-empty alias ancestor directory: place an untracked file inside
        //    `old_dir` (switching back to `old_dir` if needed). On a volume that
        //    aliases the two spellings, `make_parents` must refuse to write into
        //    the wrong-spelling non-empty directory and record `PATH_IN_THE_WAY`.
        let mut f2 = with_folding(setup(), folding);
        write(&f2, &old_file, b"v1");
        assert!(snap(&mut f2), "{label}");
        let untracked = format!("{old_dir}/untracked.txt");
        write(&f2, &untracked, b"keep me");

        let mut map2 = current_flat(&f2);
        let entry2 = map2.remove(old_file.as_bytes()).unwrap();
        map2.insert(new_file.as_bytes().to_vec(), entry2);
        let to2 = tree_of(&f2, &map2);
        let r2 = go(&mut f2, &to2);
        assert_eq!(read(&f2, &untracked).unwrap(), b"keep me", "{label}");
        if on_disk_aliases {
            assert_eq!(
                with_reasons(&f2, &r2.unmaterialized),
                vec![(
                    new_file.as_bytes().to_vec(),
                    reason::PATH_IN_THE_WAY.to_vec()
                )],
                "{label}: expected PATH_IN_THE_WAY when alias dir is non-empty"
            );
            assert!(!root(&f2).join(&new_file).exists(), "{label}");
        } else {
            // On a case-/normalization-sensitive host volume, `new_dir` is a
            // distinct directory from `old_dir`, so `other_alias_of` returns None
            // and checkout succeeds cleanly without touching `old_dir`.
            assert!(r2.unmaterialized.is_empty(), "{label}: {r2:?}");
            assert_eq!(read(&f2, &new_file).unwrap(), b"v1", "{label}");
        }
    }
}

#[test]
fn nested_wrong_case_ancestor_rename_replaces_empty_and_protects_non_empty() {
    // 1) Empty nested wrong-case ancestor chain: `Dir/sub/file.txt` -> `dir/sub/file.txt`.
    let mut f = with_folding(setup(), NTFS);
    write(&f, "Dir/sub/file.txt", b"v1");
    assert!(snap(&mut f));

    let on_disk_aliases = same_entry(&root(&f).join("Dir"), &root(&f).join("dir")).unwrap_or(false);

    let mut map = current_flat(&f);
    let entry = map.remove(b"Dir/sub/file.txt".as_slice()).unwrap();
    map.insert(b"dir/sub/file.txt".to_vec(), entry);
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert!(r.unmaterialized.is_empty(), "{r:?}");
    assert_eq!(read(&f, "dir/sub/file.txt").unwrap(), b"v1");
    let listed: Vec<Vec<u8>> = fs::read_dir(root(&f))
        .unwrap()
        .filter_map(|e| os_bytes(&e.unwrap().file_name()))
        .collect();
    assert!(
        listed.iter().any(|n| n.as_slice() == b"dir"),
        "expected `dir` on disk, got {listed:?}"
    );

    // 2) Non-empty nested wrong-case ancestor (`Dir/sub/untracked.txt`): must
    //    not mark `dir` or `dir/sub` verified or write into `Dir/sub`.
    let mut f2 = with_folding(setup(), NTFS);
    write(&f2, "Dir/sub/file.txt", b"v1");
    assert!(snap(&mut f2));
    write(&f2, "Dir/sub/untracked.txt", b"keep nested");

    let mut map2 = current_flat(&f2);
    let entry2 = map2.remove(b"Dir/sub/file.txt".as_slice()).unwrap();
    map2.insert(b"dir/sub/file.txt".to_vec(), entry2);
    let to2 = tree_of(&f2, &map2);
    let r2 = go(&mut f2, &to2);
    assert_eq!(read(&f2, "Dir/sub/untracked.txt").unwrap(), b"keep nested");
    if on_disk_aliases {
        assert_eq!(
            with_reasons(&f2, &r2.unmaterialized),
            vec![(
                b"dir/sub/file.txt".to_vec(),
                reason::PATH_IN_THE_WAY.to_vec()
            )],
            "expected PATH_IN_THE_WAY when nested alias dir is non-empty"
        );
        assert!(!root(&f2).join("dir/sub/file.txt").exists());
    } else {
        assert!(r2.unmaterialized.is_empty(), "{r2:?}");
        assert_eq!(read(&f2, "dir/sub/file.txt").unwrap(), b"v1");
    }

    // 3) Outer wrong-case ancestor non-empty (`Dir/keep.txt`) while inner
    //    `Dir/sub` is empty: `dir` cannot be replaced, so `dir/sub/file.txt`
    //    must record PATH_IN_THE_WAY rather than writing into `Dir/sub`.
    let mut f3 = with_folding(setup(), NTFS);
    write(&f3, "Dir/sub/file.txt", b"v1");
    assert!(snap(&mut f3));
    write(&f3, "Dir/keep.txt", b"keep outer");

    let mut map3 = current_flat(&f3);
    let entry3 = map3.remove(b"Dir/sub/file.txt".as_slice()).unwrap();
    map3.insert(b"dir/sub/file.txt".to_vec(), entry3);
    let to3 = tree_of(&f3, &map3);
    let r3 = go(&mut f3, &to3);
    assert_eq!(read(&f3, "Dir/keep.txt").unwrap(), b"keep outer");
    if on_disk_aliases {
        assert_eq!(
            with_reasons(&f3, &r3.unmaterialized),
            vec![(
                b"dir/sub/file.txt".to_vec(),
                reason::PATH_IN_THE_WAY.to_vec()
            )],
            "expected PATH_IN_THE_WAY when outer alias dir is non-empty"
        );
        assert!(!root(&f3).join("dir/sub/file.txt").exists());
    } else {
        assert!(r3.unmaterialized.is_empty(), "{r3:?}");
        assert_eq!(read(&f3, "dir/sub/file.txt").unwrap(), b"v1");
    }
}

#[test]
fn dir_cache_invalidate_evicts_folded_aliases_and_descendants() {
    let mut cache = DirCache::default();
    assert!(cache.is_verified(b""));
    cache.mark_verified(b"");

    // Case-folding (NTFS): invalidating `Dir` evicts `Dir`, `dir`, and folded
    // descendants while keeping siblings and unrelated prefixes.
    for d in [
        b"Dir".as_slice(),
        b"dir",
        b"dir/sub",
        b"DIR/sub/leaf",
        b"dir2",
        b"other/dir",
    ] {
        cache.mark_verified(d);
    }
    cache.invalidate(b"Dir", NTFS);
    assert!(!cache.is_verified(b"Dir"));
    assert!(!cache.is_verified(b"dir"));
    assert!(!cache.is_verified(b"dir/sub"));
    assert!(!cache.is_verified(b"DIR/sub/leaf"));
    assert!(cache.is_verified(b"dir2"));
    assert!(cache.is_verified(b"other/dir"));

    // Normalization-folding (APFS): invalidating NFC evicts NFD alias and
    // descendants while preserving unrelated siblings.
    cache.mark_verified("cafe\u{0301}".as_bytes());
    cache.mark_verified("cafe\u{0301}/sub".as_bytes());
    cache.mark_verified(b"cafe2");
    cache.invalidate("Caf\u{00e9}".as_bytes(), APFS);
    assert!(!cache.is_verified("cafe\u{0301}".as_bytes()));
    assert!(!cache.is_verified("cafe\u{0301}/sub".as_bytes()));
    assert!(cache.is_verified(b"cafe2"));

    // Exact-byte mode (no folding): invalidating `Dir` keeps `dir` and `dir/sub`.
    let exact = NameFolding::default();
    for d in [b"Dir".as_slice(), b"Dir/sub", b"dir", b"dir/sub"] {
        cache.mark_verified(d);
    }
    cache.invalidate(b"Dir", exact);
    assert!(!cache.is_verified(b"Dir"));
    assert!(!cache.is_verified(b"Dir/sub"));
    assert!(cache.is_verified(b"dir"));
    assert!(cache.is_verified(b"dir/sub"));

    // Empty path clears the entire cache.
    cache.invalidate(b"", NTFS);
    assert!(!cache.is_verified(b"dir"));
    assert!(!cache.is_verified(b"dir2"));
    assert!(cache.is_verified(b""));
}

#[test]
fn short_alias_reuses_cached_listings_and_handles_folding_mismatch() {
    let mut f = setup();
    write(&f, "dir/PROGRA~1", b"a");
    write(&f, "dir/ANOTHE~1", b"b");
    write(&f, "dir/plain", b"c");

    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    ctx.folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };

    // Non-short-name paths do not touch the directory listing cache.
    assert!(!ctx.is_short_alias(b"dir/plain").unwrap());
    assert_eq!(ctx.listing_reads, 0);

    // Multiple `~[0-9]` probes in the same parent read the directory once.
    assert!(!ctx.is_short_alias(b"dir/PROGRA~1").unwrap());
    assert!(!ctx.is_short_alias(b"dir/ANOTHE~1").unwrap());
    assert!(!ctx.is_short_alias(b"dir/PROGRA~1").unwrap());
    assert_eq!(ctx.listing_reads, 1);

    // When `note_listing` removes the listed name while the path still
    // answers to `symlink_metadata` (modeling an 8.3 short alias), the
    // cached listing reports an alias without re-reading the directory.
    ctx.note_listing(b"dir/PROGRA~1", false);
    assert!(ctx.is_short_alias(b"dir/PROGRA~1").unwrap());
    assert_eq!(ctx.listing_reads, 1);

    // Re-adding via `note_listing` updates the cache in place.
    ctx.note_listing(b"dir/PROGRA~1", true);
    assert!(!ctx.is_short_alias(b"dir/PROGRA~1").unwrap());
    assert_eq!(ctx.listing_reads, 1);

    // When `folding` does not match `portable::fold_key` (for example, a
    // case-sensitive directory or a normalizing volume), `listing_has_folded_name`
    // still finds case-folded matches in memory without assuming identical keys.
    let cs_folding = NameFolding {
        case: false,
        normalization: Normalization::None,
    };
    let mut cs_listing: Listing = HashMap::new();
    cs_listing.insert(b"PROGRA~1".to_vec(), vec![b"PROGRA~1".to_vec()]);
    assert!(listing_has_folded_name(
        &cs_listing,
        cs_folding,
        b"progra~1"
    ));
    assert!(!listing_has_folded_name(
        &cs_listing,
        cs_folding,
        b"OTHER~1"
    ));

    let norm_folding = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    let mut norm_listing: Listing = HashMap::new();
    let key = norm_folding.key(b"PROGRA~1");
    norm_listing.insert(key, vec![b"PROGRA~1".to_vec()]);
    assert!(listing_has_folded_name(
        &norm_listing,
        norm_folding,
        b"progra~1"
    ));
    assert!(!listing_has_folded_name(
        &norm_listing,
        norm_folding,
        b"OTHER~1"
    ));
}

#[test]
fn link_names_dir_uses_folded_index_when_folding_is_enabled() {
    let mut f = setup();
    let map = with(BTreeMap::new(), "d/e/f", Some(file(&f, b"x")));
    let to = tree_of(&f, &map);
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &to,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    ctx.folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };

    assert!(ctx.link_names_dir(b"l", b"D/E"));
    assert!(ctx.link_names_dir(b"x/l", b"../D"));
    assert!(!ctx.link_names_dir(b"l", b"D/E/F"));
    assert!(!ctx.link_names_dir(b"l", b"MISSING"));
}

#[test]
fn stage_link_fallback_queues_pending_sync_and_commits_in_batch() {
    let mut f = setup();
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let sym_a = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"target_a"),
    };
    let sym_b = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"target_b"),
    };

    let wc_root = root(&f);
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    ctx.force_link_fallback = true;

    // `stage_write` returns `PendingSync::File(_)` instead of syncing
    // synchronously inside `stage_link`.
    let mut prepared = ctx.stage_write(b"link_a", &sym_a).unwrap();
    match &prepared {
        PreparedWrite::Staged {
            staged:
                Staged::Temp {
                    dir_link,
                    state: PathState::SymlinkAsFile { target },
                    ..
                },
            pending_sync,
            ..
        } => {
            assert!(!dir_link);
            assert_eq!(target, &sym_a.target);
            assert!(
                matches!(pending_sync, PendingSync::File(_)),
                "fallback link should queue its file handle in pending_sync"
            );
        }
        _ => panic!("expected Staged fallback symlink with pending_sync"),
    }
    prepared.cleanup();
    assert_no_temp_files(&wc_root);

    // `write_same_depth` syncs and commits fallback links alongside the batch.
    let batch = vec![
        (b"link_a".to_vec(), sym_a.clone()),
        (b"link_b".to_vec(), sym_b.clone()),
    ];
    let actions = HashMap::from([
        (b"link_a".to_vec(), Action::Proceed),
        (b"link_b".to_vec(), Action::Proceed),
    ]);
    ctx.write_same_depth(&batch, &actions).unwrap();

    assert!(matches!(
        ctx.next_record(b"link_a").map(|r| &r.state),
        Some(PathState::SymlinkAsFile { target }) if target == &sym_a.target
    ));
    assert!(matches!(
        ctx.next_record(b"link_b").map(|r| &r.state),
        Some(PathState::SymlinkAsFile { target }) if target == &sym_b.target
    ));
    drop(ctx);

    assert_no_temp_files(&wc_root);
    assert_eq!(read(&f, "link_a").unwrap(), b"target_a");
    assert_eq!(read(&f, "link_b").unwrap(), b"target_b");
}

#[test]
fn ancestor_lookups_scale_with_unique_directories() {
    let mut f = setup();
    let mut paths = Vec::new();
    // 40 depth-3 files across 8 unique ancestor directories:
    // d0, d0/s0, d0/s0/t0, d0/s0/t1, d1, d1/s0, d1/s0/t0, d1/s0/t1.
    for d in 0..2 {
        for t in 0..2 {
            for i in 0..10 {
                let p = format!("d{d}/s0/t{t}/file_{i}.txt");
                write(&f, &p, format!("v1-{p}").as_bytes());
                paths.push(p);
            }
        }
    }
    assert!(snap(&mut f));

    let mut map = current_flat(&f);
    for p in &paths {
        map = with(map, p, Some(file(&f, format!("v2-{p}").as_bytes())));
    }
    let to = tree_of(&f, &map);

    checkout_probe::reset();
    let r = go(&mut f, &to);
    let counts = checkout_probe::counts();

    assert_eq!(r.written.len(), 40);
    // Uncached checkout walks 4 * W * d = 4 * 40 * 3 = 480 ancestors.
    // With DirFdCache / DirCache, each of the 8 unique ancestor directories
    // is verified once.
    assert_eq!(
        counts.ancestor_lookups, 8,
        "expected 1 lookup per unique ancestor dir (8), got {counts:?}"
    );
    for p in &paths {
        assert_eq!(read(&f, p).unwrap(), format!("v2-{p}").as_bytes());
    }
}

#[cfg(unix)]
#[test]
fn non_racy_recheck_reuses_step3_read_while_racy_and_edited_files_reread() {
    let mut f = setup();
    let paths = [
        "a/b/c/f0.txt",
        "a/b/c/f1.txt",
        "a/b/c/f2.txt",
        "a/b/c/f3.txt",
    ];
    for p in paths {
        write(&f, p, b"v1-data");
    }
    assert!(snap(&mut f));

    // Part 1: files just created are inside the racy-clean window, so Step 4
    // must re-read every file instead of reusing Step 3.
    let mut map_v2 = current_flat(&f);
    for p in paths {
        map_v2 = with(map_v2, p, Some(file(&f, b"v2-data")));
    }
    let to_v2 = tree_of(&f, &map_v2);
    checkout_probe::reset();
    let r1 = go(&mut f, &to_v2);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 4);
    assert_eq!(
        c1.recheck_hits, 0,
        "racy files must not skip Step 4 re-read: {c1:?}"
    );
    assert_eq!(
        c1.file_reads, 8,
        "racy files must be read in both Step 3 and Step 4: {c1:?}"
    );

    // Part 2: once observed_ns is strictly past ctime + FAST_PATH_MARGIN_NS (2s),
    // Step 4 verifies the fstat fingerprint via statat and reuses Step 3.
    let _clock =
        checkout_probe::set_now_ns_offset(crate::wc::state::FAST_PATH_MARGIN_NS + 1_000_000_000);
    let mut map_v3 = current_flat(&f);
    for p in paths {
        map_v3 = with(map_v3, p, Some(file(&f, b"v3-data")));
    }
    let to_v3 = tree_of(&f, &map_v3);
    checkout_probe::reset();
    let r2 = go(&mut f, &to_v3);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 4);
    assert_eq!(
        c2.recheck_hits, 4,
        "non-racy files should reuse Step 3 reads: {c2:?}"
    );
    assert_eq!(
        c2.file_reads, 4,
        "non-racy files should be read only once (Step 3): {c2:?}"
    );

    // Part 3: even outside the racy-clean window, a same-size same-mtime
    // rewrite at BeforeReplace updates ctime, forcing a re-read and rescue.
    let mut map_v4 = current_flat(&f);
    for p in paths {
        map_v4 = with(map_v4, p, Some(file(&f, b"v4-data")));
    }
    let to_v4 = tree_of(&f, &map_v4);
    let target = root(&f).join("a/b/c/f1.txt");
    fault::set(move |p| {
        use std::os::unix::fs::MetadataExt;
        if *p == Point::BeforeReplace(b"a/b/c/f1.txt".to_vec()) {
            let before = fs::metadata(&target).unwrap();
            let time = before.modified().unwrap();
            let before_ctime = (before.ctime(), before.ctime_nsec());
            fs::write(&target, b"late-ed").unwrap();
            let file = File::options().write(true).open(&target).unwrap();
            file.set_modified(time).unwrap();
            // On Linux filesystems with coarse kernel timestamp ticks (1–4 ms),
            // Part 2 and Part 3 can execute in the same tick; re-apply
            // set_modified until the real filesystem ctime advances.
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            while std::time::Instant::now() < deadline {
                let after = fs::metadata(&target).unwrap();
                if (after.ctime(), after.ctime_nsec()) != before_ctime {
                    break;
                }
                std::thread::yield_now();
                file.set_modified(time).unwrap();
            }
        }
        false
    });
    checkout_probe::reset();
    let r3 = go(&mut f, &to_v4);
    fault::clear();
    let c3 = checkout_probe::counts();
    assert_eq!(r3.written.len(), 4);
    assert_eq!(r3.rescues.len(), 1, "late edit must be rescued: {r3:?}");
    assert_eq!(
        content_in(&f, &r3.rescues[0].revision, "a/b/c/f1.txt").unwrap(),
        b"late-ed"
    );
    assert_eq!(
        c3.recheck_hits, 3,
        "unchanged siblings reuse Step 3 while edited file forces re-read: {c3:?}"
    );
    assert_eq!(
        c3.file_reads, 5,
        "4 Step 3 reads + 1 forced Step 4 re-read for the edited file: {c3:?}"
    );
}

#[cfg(unix)]
#[test]
fn dir_fd_cache_eviction_and_invalidation_preserve_safety_and_symlink_rejection() {
    struct CapReset;
    impl Drop for CapReset {
        fn drop(&mut self) {
            checkout_probe::set_dir_fd_cache_cap(None);
        }
    }
    let _reset = CapReset;
    checkout_probe::set_dir_fd_cache_cap(Some(2));

    let mut f = setup();
    let mut map = BTreeMap::new();
    for i in 0..6 {
        let p = format!("a{i}/b{i}/c{i}/file.txt");
        map = with(map, &p, Some(file(&f, format!("v1-{i}").as_bytes())));
    }
    let to_v1 = tree_of(&f, &map);

    checkout_probe::reset();
    let r1 = go(&mut f, &to_v1);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 6);
    assert!(
        c1.dir_fd_evictions > 0,
        "cap=2 across 6 depth-3 trees must trigger LRU evictions: {c1:?}"
    );
    for i in 0..6 {
        assert_eq!(
            read(&f, &format!("a{i}/b{i}/c{i}/file.txt")).unwrap(),
            format!("v1-{i}").as_bytes()
        );
    }

    // Remove `a0/b0/c0/file.txt` so empty-dir pruning deletes `a0/b0/c0`,
    // `a0/b0`, and `a0`, invalidating cached FDs for that subtree.
    let map_removed = with(current_flat(&f), "a0/b0/c0/file.txt", None);
    let to_removed = tree_of(&f, &map_removed);
    let r2 = go(&mut f, &to_removed);
    assert_eq!(r2.removed, vec![b"a0/b0/c0/file.txt".to_vec()]);
    assert!(!root(&f).join("a0").exists());

    // Plant a symlink at `a0` pointing outside the working copy, then check
    // out `a0/b0/c0/new.txt`. The symlink must be replaced, never followed.
    let outside = f._dir.0.join("outside-eviction-target");
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, root(&f).join("a0")).unwrap();

    let map_recreated = with(
        current_flat(&f),
        "a0/b0/c0/new.txt",
        Some(file(&f, b"safe-inside")),
    );
    let to_recreated = tree_of(&f, &map_recreated);
    let r3 = go(&mut f, &to_recreated);
    assert_eq!(r3.written, vec![b"a0/b0/c0/new.txt".to_vec()]);
    assert!(!fs::symlink_metadata(root(&f).join("a0"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(read(&f, "a0/b0/c0/new.txt").unwrap(), b"safe-inside");
    assert!(
        fs::read_dir(&outside).unwrap().next().is_none(),
        "checkout must never write through a symlinked ancestor"
    );
}

#[test]
fn rescue_batches_prepass_and_step4_objects_durably_before_record() {
    let mut f = setup();
    for i in 0..20 {
        write(
            &f,
            &format!("src/d{}/f{i}.txt", i % 4),
            format!("base-{i}").as_bytes(),
        );
    }
    assert!(snap(&mut f));

    let mut target = BTreeMap::new();
    for i in 0..20 {
        let path = format!("src/d{}/f{i}.txt", i % 4);
        // Dirty every file on disk so Step 3 prepass must rescue all 20.
        write(&f, &path, format!("dirty-{i}").as_bytes());
        target = with(
            target,
            &path,
            Some(file(&f, format!("next-{i}").as_bytes())),
        );
    }
    let to = tree_of(&f, &target);

    // Also mutate one file during Step 4 BeforeReplace to exercise Step 4
    // batched rescue durability.
    let step4_path = b"src/d0/f0.txt".to_vec();
    let step4_disk = root(&f).join("src/d0/f0.txt");
    let mut mutated = false;
    fault::set(move |p| {
        if !mutated && matches!(p, Point::BeforeReplace(path) if path == &step4_path) {
            mutated = true;
            fs::write(&step4_disk, b"step4-late-edit").unwrap();
        }
        false
    });
    let report = go(&mut f, &to);
    fault::clear();

    assert_eq!(report.rescues.len(), 2, "expected Step 3 + Step 4 rescues");
    let prepass_rev = &report.rescues[0].revision;
    let step4_rev = &report.rescues[1].revision;

    for i in 0..20 {
        let path = format!("src/d{}/f{i}.txt", i % 4);
        assert_eq!(
            content_in(&f, prepass_rev, &path).unwrap(),
            format!("dirty-{i}").as_bytes()
        );
        assert_eq!(read(&f, &path).unwrap(), format!("next-{i}").as_bytes());
    }
    assert_eq!(
        content_in(&f, step4_rev, "src/d0/f0.txt").unwrap(),
        b"step4-late-edit"
    );
}

#[test]
fn blob_handoff_reuses_planning_reads_and_respects_budget_and_manifests() {
    struct BudgetReset;
    impl Drop for BudgetReset {
        fn drop(&mut self) {
            checkout_probe::set_blob_cache_budget(None);
        }
    }

    let mut f = setup();
    write(&f, "a.txt", b"initial-a");
    write(&f, "b.txt", b"initial-b");
    assert!(snap(&mut f));

    // Part 1: Multiple changed Blob entries (including duplicate target ObjectId,
    // an executable, and a symlink on Unix) fit within the default memory cap,
    // so Step 4 stages every entry from the planning handoff cache without
    // calling read_file / ObjectStore::get a second time.
    let shared_blob = blob(&f, b"shared-payload-12345");
    let unique_blob = blob(&f, b"unique-payload-67890");
    let exec_blob = blob(&f, b"#!/bin/sh\necho hi\n");
    let mut map = BTreeMap::new();
    map.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: shared_blob.clone(),
        },
    );
    map.insert(
        b"b.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: shared_blob.clone(),
        },
    );
    map.insert(
        b"c.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: unique_blob.clone(),
        },
    );
    map.insert(
        b"run.sh".to_vec(),
        Entry {
            kind: EntryKind::Executable,
            target: exec_blob.clone(),
        },
    );
    #[cfg(unix)]
    let expected_hits = {
        let sym_blob = blob(&f, b"a.txt");
        map.insert(
            b"link".to_vec(),
            Entry {
                kind: EntryKind::Symlink,
                target: sym_blob,
            },
        );
        5u64
    };
    #[cfg(not(unix))]
    let expected_hits = 4u64;

    let to = tree_of(&f, &map);
    checkout_probe::reset();
    let r = go(&mut f, &to);
    let counts = checkout_probe::counts();
    assert_eq!(r.written.len(), expected_hits as usize);
    assert_eq!(
        counts.blob_handoff_hits, expected_hits,
        "all blobs within budget should stage from handoff cache: {counts:?}"
    );
    assert_eq!(
        counts.blob_handoff_misses, 0,
        "no blob within budget should re-read from object store in Step 4: {counts:?}"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"shared-payload-12345");
    assert_eq!(read(&f, "b.txt").unwrap(), b"shared-payload-12345");
    assert_eq!(read(&f, "c.txt").unwrap(), b"unique-payload-67890");
    assert_eq!(read(&f, "run.sh").unwrap(), b"#!/bin/sh\necho hi\n");

    // Part 2: Blobs exceeding the per-object or total cache budget and
    // FileManifest targets must fall back to read_file / streaming without
    // exceeding the configured byte budget.
    let _reset = BudgetReset;
    checkout_probe::set_blob_cache_budget(Some((16, 10)));

    let small1 = file(&f, b"12345678"); // 8 bytes (fits: 8 <= 10, total 8 <= 16)
    let small2 = file(&f, b"abcdefgh"); // 8 bytes (fits: 8 <= 10, total 16 <= 16)
    let over_budget = file(&f, b"overflow"); // 8 bytes (exceeds remaining 0 budget)
    let over_per_blob = file(&f, b"twelve-bytes"); // 12 bytes (exceeds max_blob_bytes 10)
    let chunked_payload = vec![b'M'; 1_200_000]; // > 1 MiB -> stored as FileManifest
    let manifest_id = store_file(
        f.repo.store(),
        f.repo.config().hash,
        &chunked_payload,
        &ChunkerParams::default(),
    )
    .unwrap();
    let manifest_entry = Entry {
        kind: EntryKind::File,
        target: manifest_id,
    };

    let mut map2 = BTreeMap::new();
    map2.insert(b"s1.txt".to_vec(), small1);
    map2.insert(b"s2.txt".to_vec(), small2);
    map2.insert(b"over_budget.txt".to_vec(), over_budget);
    map2.insert(b"over_single.txt".to_vec(), over_per_blob);
    map2.insert(b"manifest.bin".to_vec(), manifest_entry);
    let to2 = tree_of(&f, &map2);

    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 5);
    assert!(
        c2.blob_cache_peak_bytes <= 16,
        "blob cache must never exceed configured byte budget (16): {c2:?}"
    );
    assert_eq!(
        c2.blob_handoff_hits, 2,
        "only the two blobs fitting the 16-byte budget should hit: {c2:?}"
    );
    assert_eq!(
        c2.blob_handoff_misses, 3,
        "over-budget, oversized, and FileManifest targets must fall back: {c2:?}"
    );
    assert_eq!(read(&f, "s1.txt").unwrap(), b"12345678");
    assert_eq!(read(&f, "s2.txt").unwrap(), b"abcdefgh");
    assert_eq!(read(&f, "over_budget.txt").unwrap(), b"overflow");
    assert_eq!(read(&f, "over_single.txt").unwrap(), b"twelve-bytes");
    assert_eq!(read(&f, "manifest.bin").unwrap(), chunked_payload);
}

#[cfg(unix)]
#[test]
fn settled_prepass_skips_step3_read_and_falls_back_on_racy_or_modified_or_missing_object() {
    let mut f = setup();
    let initial_files = [
        ("a.txt", b"alpha-01".as_slice()),
        ("b.txt", b"bravo-02".as_slice()),
        ("c.txt", b"charl-03".as_slice()),
        ("d.txt", b"delta-04".as_slice()),
        ("e.txt", b"echoo-05".as_slice()),
        ("f.txt", b"foxtr-06".as_slice()),
    ];
    for (p, data) in initial_files {
        write(&f, p, data);
    }
    // Let files settle past FAST_PATH_MARGIN_NS (2s), then snapshot (like `ord status`)
    // so `.ord/wc-state` records settled Unix fingerprints with `written_ms > ctime_ns + 2s`.
    std::thread::sleep(Duration::from_millis(2200));
    assert!(snap(&mut f));

    // Part 1: Settled regular files with matching wc-state fingerprints and
    // present store objects skip Step 3 disk reads AND reuse Step 3 in Step 4.
    let mut map1 = current_flat(&f);
    map1 = with(map1, "a.txt", Some(file(&f, b"alpha-v2")));
    map1 = with(map1, "b.txt", Some(file(&f, b"bravo-v2")));
    let to1 = tree_of(&f, &map1);
    checkout_probe::reset();
    let r1 = go(&mut f, &to1);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 2);
    assert!(r1.rescues.is_empty());
    assert_eq!(
        c1.settled_prepass_hits, 2,
        "settled files should hit Step 3 fast path: {c1:?}"
    );
    assert_eq!(
        c1.recheck_hits, 2,
        "settled files should also reuse Step 3 in Step 4: {c1:?}"
    );
    assert_eq!(
        c1.file_reads, 0,
        "settled files should require zero working-copy file reads: {c1:?}"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"alpha-v2");
    assert_eq!(read(&f, "b.txt").unwrap(), b"bravo-v2");

    // Part 2: A file just written by Part 1 has a racy ctime_ns within
    // FAST_PATH_MARGIN_NS, so it must fall back to full disk reads in Step 3
    // and Step 4.
    let mut map2 = current_flat(&f);
    map2 = with(map2, "a.txt", Some(file(&f, b"alpha-v3")));
    let to2 = tree_of(&f, &map2);
    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 1);
    assert_eq!(
        c2.settled_prepass_hits, 0,
        "racy file must not hit Step 3 settled fast path: {c2:?}"
    );
    assert_eq!(
        c2.file_reads, 2,
        "racy file must be read in both Step 3 and Step 4: {c2:?}"
    );

    // Part 3: Modified content with preserved mtime_ns and size still updates
    // ctime_ns on Unix, forcing Step 3 fallback and rescue.
    let c_path = root(&f).join("c.txt");
    let c_mtime = fs::metadata(&c_path).unwrap().modified().unwrap();
    fs::write(&c_path, b"MODIF-03").unwrap();
    File::options()
        .write(true)
        .open(&c_path)
        .unwrap()
        .set_modified(c_mtime)
        .unwrap();
    let mut map3 = current_flat(&f);
    map3 = with(map3, "c.txt", Some(file(&f, b"charl-v2")));
    let to3 = tree_of(&f, &map3);
    checkout_probe::reset();
    let r3 = go(&mut f, &to3);
    let c3 = checkout_probe::counts();
    assert_eq!(c3.settled_prepass_hits, 0);
    assert!(c3.file_reads >= 1);
    assert_eq!(
        r3.rescues.len(),
        1,
        "modified c.txt must be rescued: {r3:?}"
    );
    assert_eq!(
        content_in(&f, &r3.rescues[0].revision, "c.txt").unwrap(),
        b"MODIF-03"
    );

    // Part 4: Changed inode (atomic rename replacement with same size & mtime)
    // must miss Step 3 settled fast path and rescue the replacement bytes.
    let d_path = root(&f).join("d.txt");
    let d_mtime = fs::metadata(&d_path).unwrap().modified().unwrap();
    let d_tmp = root(&f).join(".tmp-replace-d");
    fs::write(&d_tmp, b"INODE-04").unwrap();
    File::options()
        .write(true)
        .open(&d_tmp)
        .unwrap()
        .set_modified(d_mtime)
        .unwrap();
    #[allow(clippy::disallowed_methods)]
    fs::rename(&d_tmp, &d_path).unwrap();
    let mut map4 = current_flat(&f);
    map4 = with(map4, "d.txt", Some(file(&f, b"delta-v2")));
    let to4 = tree_of(&f, &map4);
    checkout_probe::reset();
    let r4 = go(&mut f, &to4);
    let c4 = checkout_probe::counts();
    assert_eq!(c4.settled_prepass_hits, 0);
    assert!(c4.file_reads >= 1);
    assert_eq!(
        r4.rescues.len(),
        1,
        "replaced-inode d.txt must be rescued: {r4:?}"
    );
    assert_eq!(
        content_in(&f, &r4.rescues[0].revision, "d.txt").unwrap(),
        b"INODE-04"
    );

    // Part 5: Missing store object forces Step 3 fallback even when the disk
    // fingerprint is settled and unchanged, re-storing the missing blob.
    let old_e_id = WcState::load(&f.repo)
        .unwrap()
        .records
        .get(b"e.txt".as_slice())
        .unwrap()
        .state
        .disk_content()
        .unwrap()
        .clone();
    let digest_hex = hex::encode(old_e_id.digest());
    let obj_path = f
        .repo
        .dir()
        .join("objects")
        .join(old_e_id.alg().name())
        .join(&digest_hex[..2])
        .join(&digest_hex[2..]);
    assert!(obj_path.exists(), "expected object file at {obj_path:?}");
    fs::remove_file(&obj_path).unwrap();
    assert!(!f.repo.store().contains(&old_e_id).unwrap());

    let mut map5 = current_flat(&f);
    map5 = with(map5, "e.txt", Some(file(&f, b"echoo-v2")));
    let to5 = tree_of(&f, &map5);
    checkout_probe::reset();
    let r5 = go(&mut f, &to5);
    let c5 = checkout_probe::counts();
    assert_eq!(r5.written.len(), 1);
    assert_eq!(
        c5.settled_prepass_hits, 0,
        "missing store object must disable Step 3 fast path: {c5:?}"
    );
    assert!(c5.file_reads >= 1);
    assert!(
        f.repo.store().contains(&old_e_id).unwrap(),
        "fallback Step 3 read must re-store the missing object before replacing e.txt"
    );

    // Part 6: Older wc-state record without fingerprint metadata falls back to
    // reading from disk in Step 3.
    let mut state = WcState::load(&f.repo).unwrap();
    state
        .records
        .get_mut(b"f.txt".as_slice())
        .unwrap()
        .fingerprint = None;
    state.save(&f.repo).unwrap();

    let mut map6 = current_flat(&f);
    map6 = with(map6, "f.txt", Some(file(&f, b"foxtr-v2")));
    let to6 = tree_of(&f, &map6);
    checkout_probe::reset();
    let r6 = go(&mut f, &to6);
    let c6 = checkout_probe::counts();
    assert_eq!(r6.written.len(), 1);
    assert_eq!(c6.settled_prepass_hits, 0);
    assert_eq!(
        c6.file_reads, 1,
        "record without fingerprint must read in Step 3 (and reuse in Step 4): {c6:?}"
    );
}

#[test]
fn macos_rejects_non_utf8_names_as_not_utf8_while_linux_allows_raw_bytes() {
    assert_eq!(
        name_problem_for_platform(b"nonutf8-\xff", false, true),
        Some(Problem::NotUtf8)
    );
    assert_eq!(
        name_problem_for_platform(b"nonutf8-\xff", false, false),
        None
    );
    assert_eq!(
        name_problem_for_platform(b"nonutf8-\xff", true, false),
        Some(Problem::NotUtf8)
    );
    assert_eq!(name_problem_for_platform(b"CON", false, true), None);
    assert_eq!(
        name_problem_for_platform(b"CON", true, false),
        Some(Problem::ReservedName)
    );
    assert_eq!(name_problem_for_platform(b"valid.txt", false, true), None);

    #[cfg(unix)]
    {
        assert!(os_name_for_unix(b"nonutf8-\xff", true).is_none());
        assert!(os_name_for_unix(b"nonutf8-\xff", false).is_some());
        assert!(os_name_for_unix(b"valid.txt", true).is_some());
        assert!(os_name_for_unix(b".git", true).is_none());
        assert!(os_name_for_unix(b".git", false).is_none());
    }
}

mod sync_pool_tests;
mod windows_fast_path_tests;
