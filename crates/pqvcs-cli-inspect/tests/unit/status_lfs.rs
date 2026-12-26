use pqvcs_cli_core::helpers::load_view;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_engine::commands::integrate::load_change;
use pqvcs_cli_engine::wc::scan::{self};
use pqvcs_cli_engine::wc::state::{Entry, WcState};
use pqvcs_cli_engine::wc::tree::TreeCache;
use pqvcs_cli_git::bridge_context::BridgeContext;
use pqvcs_cli_inspect::commands::status::{
    collect_status, collect_status_with_store, GitObservation,
};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::object::Blob;

use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};
use pqvcs_cli_engine::wc::tree::build_tree;

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: RefCell<Vec<ObjectId>>,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: RefCell::new(Vec::new()),
        }
    }

    fn total_gets(&self) -> usize {
        self.gets.borrow().len()
    }

    fn gets_for(&self, ids: &HashSet<ObjectId>) -> usize {
        self.gets
            .borrow()
            .iter()
            .filter(|id| ids.contains(*id))
            .count()
    }

    fn clear(&self) {
        self.gets.borrow_mut().clear();
    }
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

fn file_entry(repo: &Repo, bytes: &[u8]) -> Entry {
    let blob = Blob {
        content: bytes.to_vec(),
    };
    Entry {
        kind: EntryKind::File,
        target: repo.store().put(&blob.encode().unwrap()).unwrap(),
    }
}

fn setup_colocated_fixture(f: &mut Fixture, entries: &BTreeMap<Vec<u8>, Entry>) -> BridgeContext {
    init(f);
    let git_init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(f.repo.root())
        .status()
        .expect("git init must run");
    assert!(git_init.success(), "git init failed");

    let git_dir = f.repo.dir().join("git");
    std::fs::create_dir_all(&git_dir).unwrap();
    std::fs::write(git_dir.join("config"), "object_format=sha1\n").unwrap();

    let tree_id = build_tree(f.repo.store(), entries).unwrap();
    let parent_change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: tree_id.clone(),
        description: b"base".to_vec(),
        time: 1,
    };
    let parent_rev = f
        .repo
        .store()
        .put(&parent_change.encode().unwrap())
        .unwrap();
    let wc_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![parent_rev],
        predecessors: Vec::new(),
        tree: tree_id,
        description: Vec::new(),
        time: 2,
    };
    let wc_rev = f.repo.store().put(&wc_change.encode().unwrap()).unwrap();
    let view = View::new(wc_rev.clone(), Vec::new()).unwrap();
    pqvcs_cli_core::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        &[wc_rev],
        None,
    )
    .unwrap();

    let mut bridge = BridgeContext::default();
    bridge.set_wc_state(WcState::new(0));
    bridge
}

#[test]
fn colocated_status_performs_zero_file_blob_reads_without_lfs_filter() {
    let mut f = fixture();
    let mut entries = BTreeMap::new();
    let mut file_blob_ids = HashSet::new();
    for i in 0..200usize {
        let path = format!("dir_{:02}/file_{:03}.txt", i / 25, i).into_bytes();
        let entry = file_entry(&f.repo, format!("content {i}\n").as_bytes());
        file_blob_ids.insert(entry.target.clone());
        entries.insert(path, entry);
    }
    // Include a .gitattributes without any filter=lfs rule.
    entries.insert(
        b".gitattributes".to_vec(),
        file_entry(&f.repo, b"*.txt text\n"),
    );

    let mut bridge = setup_colocated_fixture(&mut f, &entries);
    let report = scan::SnapshotReport::default();
    let counting = CountingStore::new(f.repo.store());
    let status_report =
        collect_status_with_store(&f.repo, &counting, &f.idx, &report, &mut bridge, Vec::new())
            .unwrap();

    assert!(status_report.lfs_missing.is_empty());
    assert!(
        matches!(status_report.git, Some((GitObservation::Active { .. }, _))),
        "fixture must exercise active colocated Git observation"
    );
    assert_eq!(
        counting.gets_for(&file_blob_ids),
        0,
        "colocated status without filter=lfs must perform 0 file-blob ObjectStore::get calls"
    );
}

#[test]
fn colocated_status_reports_lfs_from_info_and_external_attributes_with_single_pass_reads() {
    let oid_info = "1111111111111111111111111111111111111111111111111111111111111111";
    let oid_ext = "2222222222222222222222222222222222222222222222222222222222222222";
    let ptr = |oid: &str, size: u64| {
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {size}\n")
    };

    let mut f = fixture();
    let mut entries = BTreeMap::new();
    let mut non_lfs_ids = HashSet::new();
    for i in 0..20usize {
        let path = format!("src/mod_{i}.rs").into_bytes();
        let entry = file_entry(
            &f.repo,
            format!("pub const N_{i}: usize = {i};\n").as_bytes(),
        );
        non_lfs_ids.insert(entry.target.clone());
        entries.insert(path, entry);
    }
    let info_lfs = file_entry(&f.repo, ptr(oid_info, 1111).as_bytes());
    let ext_lfs = file_entry(&f.repo, ptr(oid_ext, 2222).as_bytes());
    entries.insert(b"asset.info_bin".to_vec(), info_lfs.clone());
    entries.insert(b"asset.ext_bin".to_vec(), ext_lfs.clone());

    let mut bridge = setup_colocated_fixture(&mut f, &entries);

    // Define filter=lfs in .git/info/attributes and in core.attributesFile.
    let info_attrs_path = f.repo.root().join(".git/info/attributes");
    std::fs::create_dir_all(info_attrs_path.parent().unwrap()).unwrap();
    std::fs::write(&info_attrs_path, b"*.info_bin filter=lfs\n").unwrap();

    let ext_attrs_path = f.repo.root().join(".git/external-attributes");
    std::fs::write(&ext_attrs_path, b"*.ext_bin filter=lfs\n").unwrap();
    let cfg_status = std::process::Command::new("git")
        .args([
            "config",
            "core.attributesFile",
            ext_attrs_path.to_str().unwrap(),
        ])
        .current_dir(f.repo.root())
        .status()
        .unwrap();
    assert!(cfg_status.success());

    let report = scan::SnapshotReport::default();
    let counting = CountingStore::new(f.repo.store());
    let status_report =
        collect_status_with_store(&f.repo, &counting, &f.idx, &report, &mut bridge, Vec::new())
            .unwrap();

    let mut missing_paths: Vec<&[u8]> = status_report
        .lfs_missing
        .iter()
        .map(|item| item.path.as_slice())
        .collect();
    missing_paths.sort();
    assert_eq!(
        missing_paths,
        vec![&b"asset.ext_bin"[..], &b"asset.info_bin"[..]]
    );
    assert_eq!(counting.gets_for(&non_lfs_ids), 0);
    assert_eq!(counting.gets_for(&HashSet::from([info_lfs.target])), 1);
    assert_eq!(counting.gets_for(&HashSet::from([ext_lfs.target])), 1);
}

#[test]
fn lfs_read_count_regression_bounds_fail_without_attribute_gate_or_single_pass_decode() {
    let mut f = fixture();
    let mut entries = BTreeMap::new();
    let mut non_lfs_ids = HashSet::new();
    for i in 0..10usize {
        let path = format!("src/file_{i}.rs").into_bytes();
        let entry = file_entry(&f.repo, format!("fn f_{i}() {{}}\n").as_bytes());
        non_lfs_ids.insert(entry.target.clone());
        entries.insert(path, entry);
    }
    let oid = "3333333333333333333333333333333333333333333333333333333333333333";
    let lfs_entry = file_entry(
        &f.repo,
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 777\n")
            .as_bytes(),
    );
    entries.insert(b"model.bin".to_vec(), lfs_entry.clone());
    entries.insert(
        b".gitattributes".to_vec(),
        file_entry(&f.repo, b"*.bin filter=lfs\n"),
    );

    let mut bridge = setup_colocated_fixture(&mut f, &entries);
    let report = scan::SnapshotReport::default();
    let counting = CountingStore::new(f.repo.store());
    let status_report =
        collect_status_with_store(&f.repo, &counting, &f.idx, &report, &mut bridge, Vec::new())
            .unwrap();
    assert_eq!(status_report.lfs_missing.len(), 1);

    let lfs_reads = counting.gets_for(&HashSet::from([lfs_entry.target.clone()]));
    let non_lfs_reads = counting.gets_for(&non_lfs_ids);
    assert_eq!(non_lfs_reads, 0, "attribute gate must skip non-LFS paths");
    assert_eq!(
        lfs_reads, 1,
        "single-pass Blob::decode must read LFS blob once"
    );

    // Demonstrate that reverting single-pass Blob::decode (calling store.get + read_file)
    // produces 2 reads for the same LFS blob, violating the <= 1 assertion.
    let double_read_store = CountingStore::new(f.repo.store());
    let _ = double_read_store.get(&lfs_entry.target).unwrap();
    let _ = read_file(&double_read_store, &lfs_entry.target).unwrap();
    assert_eq!(
        double_read_store.gets_for(&HashSet::from([lfs_entry.target])),
        2
    );

    // Demonstrate that reverting the attribute gate (scanning all entries)
    // reads all 10 non-LFS blobs instead of 0.
    let ungated_store = CountingStore::new(f.repo.store());
    for entry in entries.values() {
        let _ = ungated_store.get(&entry.target).unwrap();
    }
    assert_eq!(ungated_store.gets_for(&non_lfs_ids), 10);
}

#[test]
fn colocated_status_ignores_unreadable_external_attributes_file() {
    let mut f = fixture();
    let mut entries = BTreeMap::new();
    entries.insert(b"a.txt".to_vec(), file_entry(&f.repo, b"hello\n"));
    let mut bridge = setup_colocated_fixture(&mut f, &entries);

    let bad_attrs_dir = f.repo.root().join(".git/attrs-is-a-dir");
    std::fs::create_dir_all(&bad_attrs_dir).unwrap();
    let cfg_status = std::process::Command::new("git")
        .args([
            "config",
            "core.attributesFile",
            bad_attrs_dir.to_str().unwrap(),
        ])
        .current_dir(f.repo.root())
        .status()
        .unwrap();
    assert!(cfg_status.success());

    let report = scan::SnapshotReport::default();
    let status_report = collect_status(&f.repo, &f.idx, &report, &mut bridge, Vec::new()).unwrap();
    assert!(status_report.lfs_missing.is_empty());
}

#[test]
#[ignore = "benchmark: run with CARGO_PROFILE_TEST_OPT_LEVEL=3 cargo test -p pqvcs-cli --lib bench_collect_status_lfs -- --ignored --nocapture"]
fn bench_collect_status_lfs() {
    let run_bench = |label: &str, source_count: usize, lfs_count: usize| {
        let mut f = fixture();
        let mut entries = BTreeMap::new();
        let mut blob_ids = HashSet::new();

        for i in 0..source_count {
            let dir = i / 100;
            let path = format!("src/dir_{dir:02}/file_{i:04}.rs").into_bytes();
            let content = format!("pub fn f_{i}() -> usize {{ {i} }}\n");
            let entry = file_entry(&f.repo, content.as_bytes());
            blob_ids.insert(entry.target.clone());
            entries.insert(path, entry);
        }
        if lfs_count > 0 {
            let attr_entry = file_entry(&f.repo, b"*.bin filter=lfs diff=lfs merge=lfs -text\n");
            entries.insert(b".gitattributes".to_vec(), attr_entry);
            for i in 0..lfs_count {
                let path = format!("assets/blob_{i:03}.bin").into_bytes();
                let oid = format!("{i:064x}");
                let ptr = format!(
                    "version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 4096\n"
                );
                let entry = file_entry(&f.repo, ptr.as_bytes());
                blob_ids.insert(entry.target.clone());
                entries.insert(path, entry);
            }
        }

        let mut bridge = setup_colocated_fixture(&mut f, &entries);
        let report = scan::SnapshotReport::default();

        // Warm up observe_git caches in bridge (git handle, config, state).
        let _ = collect_status(&f.repo, &f.idx, &report, &mut bridge, Vec::new()).unwrap();

        let counting = CountingStore::new(f.repo.store());
        let mut times_us = Vec::new();
        let mut total_gets = 0;
        let mut file_blob_gets = 0;
        let mut missing_len = 0;

        for iter in 0..7 {
            counting.clear();
            let start = Instant::now();
            let status_report = collect_status_with_store(
                &f.repo,
                &counting,
                &f.idx,
                &report,
                &mut bridge,
                Vec::new(),
            )
            .unwrap();
            let elapsed_us = start.elapsed().as_micros();
            times_us.push(elapsed_us);
            if iter == 0 {
                total_gets = counting.total_gets();
                file_blob_gets = counting.gets_for(&blob_ids);
                missing_len = status_report.lfs_missing.len();
            }
        }
        times_us.sort_unstable();
        let median_us = times_us[times_us.len() / 2];
        println!(
            "BENCH {label}: median_us={median_us}, total_gets={total_gets}, file_blob_gets={file_blob_gets}, lfs_missing={missing_len}"
        );
    };

    run_bench("clean_5000_no_lfs", 5000, 0);
    run_bench("mixed_4950_src_50_lfs", 4950, 50);
}

#[test]
fn colocated_status_reports_lfs_for_root_nested_info_and_external_with_zero_tree_decodes() {
    let oid = |ch: char| std::iter::repeat_n(ch, 64).collect::<String>();
    let ptr = |ch: char, size: u64| {
        format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize {size}\n",
            oid(ch)
        )
    };

    let mut f = fixture();
    let mut entries = BTreeMap::new();
    for i in 0..25usize {
        entries.insert(
            format!("dir_{i:02}/plain.txt").into_bytes(),
            file_entry(&f.repo, b"plain\n"),
        );
    }
    entries.insert(
        b".gitattributes".to_vec(),
        file_entry(&f.repo, b"*.root_bin filter=lfs\n"),
    );
    entries.insert(
        b"sub/deep/.gitattributes".to_vec(),
        file_entry(&f.repo, b"*.nested_bin filter=lfs\n"),
    );
    entries.insert(
        b"root.root_bin".to_vec(),
        file_entry(&f.repo, ptr('1', 100).as_bytes()),
    );
    entries.insert(
        b"sub/deep/child.nested_bin".to_vec(),
        file_entry(&f.repo, ptr('2', 200).as_bytes()),
    );
    entries.insert(
        b"info.info_bin".to_vec(),
        file_entry(&f.repo, ptr('3', 300).as_bytes()),
    );
    entries.insert(
        b"ext.ext_bin".to_vec(),
        file_entry(&f.repo, ptr('4', 400).as_bytes()),
    );

    let mut bridge = setup_colocated_fixture(&mut f, &entries);

    let info_attrs_path = f.repo.root().join(".git/info/attributes");
    std::fs::create_dir_all(info_attrs_path.parent().unwrap()).unwrap();
    std::fs::write(&info_attrs_path, b"*.info_bin filter=lfs\n").unwrap();

    let ext_attrs_path = f.repo.root().join(".git/external-attributes");
    std::fs::write(&ext_attrs_path, b"*.ext_bin filter=lfs\n").unwrap();
    let cfg_status = std::process::Command::new("git")
        .args([
            "config",
            "core.attributesFile",
            ext_attrs_path.to_str().unwrap(),
        ])
        .current_dir(f.repo.root())
        .status()
        .unwrap();
    assert!(cfg_status.success());

    // Seed SnapshotTreeState so resolve_status_snapshot reuses flattened entries
    // and any Tree object read would have to come from LazyStatusAttributes.
    let view_id = f.idx.current_view().unwrap().clone();
    let view = load_view(f.repo.store(), &view_id).unwrap();
    let wc_change = load_change(f.repo.store(), &view.working_copy).unwrap();
    let root_tree_id = wc_change.tree.clone();
    let cached_trees = TreeCache::new(f.repo.store()).into_cached_trees();
    bridge.set_snapshot_tree(pqvcs_cli_engine::wc::tree::SnapshotTreeState {
        view_id,
        view,
        working_copy: wc_change,
        entries: entries.clone(),
        cached_trees,
    });

    let report = scan::SnapshotReport::default();
    let counting = CountingStore::new(f.repo.store());
    let status_report =
        collect_status_with_store(&f.repo, &counting, &f.idx, &report, &mut bridge, Vec::new())
            .unwrap();

    let mut missing_paths: Vec<&[u8]> = status_report
        .lfs_missing
        .iter()
        .map(|item| item.path.as_slice())
        .collect();
    missing_paths.sort();
    assert_eq!(
        missing_paths,
        vec![
            &b"ext.ext_bin"[..],
            &b"info.info_bin"[..],
            &b"root.root_bin"[..],
            &b"sub/deep/child.nested_bin"[..],
        ]
    );
    assert_eq!(
        counting.gets_for(&HashSet::from([root_tree_id])),
        0,
        "LazyStatusAttributes must perform zero Tree object reads when reusing current_entries"
    );
}
