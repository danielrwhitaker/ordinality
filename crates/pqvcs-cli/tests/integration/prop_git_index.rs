// Feature: m3-colocated-git, Property 11: The index follows HEAD and staged work is rescued
//! Requirements 8.5, 8.6 and 8.7. Real Git supplies the index and tree
//! oracles; the signed Operation_Log identifies the rescued revision.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Output;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::state::{reason, PathState, WcState};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use proptest::prelude::*;

use crate::common::{self, Sor};
use crate::git_common::{git, init_git, isolate_git};

const EDIT: &str = "edit.txt";
const REMOVE: &str = "remove.txt";
const ADD: &str = "added file.txt";
const UNMATERIALIZED: &str = "unmaterialized.txt";
const PENDING: &str = "pending.txt";
const SAVE_ADVANCE: [&str; 3] = ["save", "-m", "advance HEAD"];

type Files = BTreeMap<String, Vec<u8>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Staging {
    OldHead,
    WorkingCopy,
    IndexOnly,
}

#[derive(Debug)]
struct Case {
    seed: u64,
    cone: Option<&'static str>,
    staging: Staging,
    change_paths: bool,
    pending: bool,
}

fn case_input() -> impl Strategy<Value = Case> {
    (
        any::<u64>(),
        prop::sample::select(vec![None, Some("docs"), Some("src")]),
        prop_oneof![
            1 => Just(Staging::OldHead),
            1 => Just(Staging::WorkingCopy),
            3 => Just(Staging::IndexOnly),
        ],
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(seed, cone, staging, change_paths, pending)| Case {
            seed,
            cone,
            staging,
            change_paths,
            pending,
        })
}

fn checked(output: Output, program: &str, args: &[&str]) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{program} {args:?}: {:?}; stdout: {}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output.stdout
}

fn git_ok(sor: &Sor, args: &[&str]) -> Vec<u8> {
    checked(git(sor, args), "git", args)
}

fn sor_ok(sor: &Sor, args: &[&str]) {
    let mut command = sor.command(args);
    isolate_git(&mut command, sor);
    command.env_remove("ORD_GIT");
    checked(command.output().unwrap(), "ord", args);
}

fn colocated(sor: &Sor) {
    init_git(sor, "false");
    sor_ok(sor, &["init", "--no-git"]);
    git_ok(
        sor,
        &["init", "--bare", "--quiet", "--template=", ".sor/.git"],
    );
    let work = sor.work();
    fs::create_dir_all(work.join(".sor/git/no-hooks")).unwrap();
    fs::create_dir_all(work.join(".git/info")).unwrap();
    fs::write(work.join(".git/info/exclude"), b"/.sor/\n").unwrap();
    fs::write(
        work.join(".sor/git/config"),
        b"format = 1\nobject_format = sha1\n",
    )
    .unwrap();
}

fn write(sor: &Sor, path: &str, bytes: &[u8]) {
    let abs = sor.work().join(path);
    fs::create_dir_all(abs.parent().unwrap()).unwrap();
    fs::write(abs, bytes).unwrap();
}

fn staged_diff(sor: &Sor) -> Vec<u8> {
    git_ok(sor, &["diff", "--cached", "--raw", "-z", "--no-ext-diff"])
}

/// Reads the saved bits before sparse mode can hide them for files that
/// exist on disk (e.g. a Pending path).
fn skip_paths(sor: &Sor) -> BTreeSet<String> {
    let listing = git_ok(
        sor,
        &["-c", "core.sparseCheckout=false", "ls-files", "-t", "-z"],
    );
    listing
        .split(|&byte| byte == 0)
        .filter_map(|record| record.strip_prefix(b"S "))
        .map(|path| std::str::from_utf8(path).unwrap().to_owned())
        .collect()
}

fn inspect<T>(sor: &Sor, inspect: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, report) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(report.unrecovered_tail_bytes, 0);
    inspect(&repo, &idx)
}

/// The first sync really exports, but HEAD has no commit before or after it.
/// A nonempty index makes any attempted reset observable.
fn check_unmoved_export(sor: &Sor) {
    let index = sor.work().join(".git/index");
    let before = fs::read(&index).unwrap();
    let diff = staged_diff(sor);
    assert!(!diff.is_empty());
    sor_ok(sor, &["restore", "--from", "@", EDIT]);
    assert_eq!(
        fs::read(index).unwrap(),
        before,
        "unmoved HEAD rewrote index"
    );
    assert_eq!(staged_diff(sor), diff);
    let head = git(sor, ["rev-parse", "--verify", "--quiet", "HEAD"]);
    assert_eq!(
        head.status.code(),
        Some(1),
        "expected unborn HEAD: {head:?}"
    );
    inspect(sor, |_, idx| {
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::GIT_EXPORT);
        assert!(!idx.ops().iter().any(|op| op.op_type == op_type::RESCUE));
    });
}

/// Until task 6.3, use Snapshot's nested-repo rule to retain absent sparse
/// entries without giving them a Bridge-owned Unmaterialized or Pending mark.
fn set_sparse_checkout(sor: &Sor, cone: Option<&str>) -> BTreeSet<String> {
    let expected = if let Some(cone) = cone {
        git_ok(sor, &["sparse-checkout", "init", "--cone"]);
        git_ok(sor, &["sparse-checkout", "set", cone]);
        let excluded = if cone == "docs" { "src" } else { "docs" };
        assert!(!sor.work().join(excluded).join("keep.txt").exists());
        fs::create_dir_all(sor.work().join(excluded).join(".git")).unwrap();
        BTreeSet::from([format!("{excluded}/keep.txt")])
    } else {
        BTreeSet::new()
    };
    let marked = skip_paths(sor);
    assert_eq!(marked, expected);
    marked
}

struct ReadOnly {
    path: PathBuf,
    old: fs::Permissions,
}

impl ReadOnly {
    fn new(path: PathBuf) -> Self {
        let old = fs::metadata(&path).unwrap().permissions();
        let mut read_only = old.clone();
        read_only.set_readonly(true);
        fs::set_permissions(&path, read_only).unwrap();
        Self { path, old }
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, self.old.clone());
    }
}

fn leave_checkout_records(sor: &Sor, case: &Case) -> Option<ReadOnly> {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let mut state = WcState::load(&repo).unwrap();
    let unmaterialized = state.records.get_mut(UNMATERIALIZED.as_bytes()).unwrap();
    unmaterialized.state = PathState::Unmaterialized {
        entry: unmaterialized.state.entry().unwrap(),
        reason: b"test checkout left path unwritten".to_vec(),
    };
    unmaterialized.size = 0;
    unmaterialized.mtime_ns = 0;
    fs::remove_file(sor.work().join(UNMATERIALIZED)).unwrap();
    let read_only = case.pending.then(|| {
        let disk_bytes = format!("blocked disk content {:016x}\n", case.seed);
        write(sor, PENDING, disk_bytes.as_bytes());
        let disk = store_file(
            repo.store(),
            repo.config().hash,
            disk_bytes.as_bytes(),
            &ChunkerParams::default(),
        )
        .unwrap();
        let pending = state.records.get_mut(PENDING.as_bytes()).unwrap();
        pending.state = PathState::Pending {
            wanted: pending.state.entry(),
            disk,
            reason: reason::READ_ONLY.to_vec(),
        };
        pending.size = disk_bytes.len() as u64;
        pending.mtime_ns = 0;
        ReadOnly::new(sor.work().join(PENDING))
    });
    state.save(&repo).unwrap();
    read_only
}

fn rematerialize(sor: &Sor, base: &Files) {
    write(sor, UNMATERIALIZED, &base[UNMATERIALIZED]);
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let mut state = WcState::load(&repo).unwrap();
    let record = state.records.get_mut(UNMATERIALIZED.as_bytes()).unwrap();
    record.state = PathState::Normal(record.state.entry().unwrap());
    state.save(&repo).unwrap();
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn read_tree(repo: &Repo, tree_id: &ObjectId, prefix: &str, files: &mut Files) {
    let tree: Tree = load(repo, tree_id);
    for entry in tree.entries() {
        let name = std::str::from_utf8(&entry.name).unwrap();
        let path = format!("{prefix}{name}");
        if entry.kind == EntryKind::Directory {
            read_tree(repo, &entry.target, &format!("{path}/"), files);
        } else {
            assert_eq!(entry.kind, EntryKind::File, "rescue mode for {path}");
            assert!(files
                .insert(path, read_file(repo.store(), &entry.target).unwrap())
                .is_none());
        }
    }
}

fn check_rescues(
    sor: &Sor,
    from: usize,
    expected: Option<&Files>,
    case: &Case,
) -> Result<(), TestCaseError> {
    inspect(sor, |repo, idx| {
        let ops = &idx.ops()[from..];
        let exported = ops.last().expect("save appended operations");
        prop_assert_eq!(exported.op_type, op_type::GIT_EXPORT, "{:?}", case);
        let rescues: Vec<_> = ops
            .iter()
            .filter(|op| op.op_type == op_type::RESCUE)
            .collect();
        prop_assert_eq!(rescues.len(), expected.is_some() as usize, "{:?}", case);
        if let Some(expected) = expected {
            let rescue = rescues[0];
            prop_assert!(rescue.position < exported.position, "{:?}", case);
            prop_assert_eq!(rescue.input_view.as_ref(), Some(&rescue.output_view));
            prop_assert_eq!(rescue.created.len(), 1);
            let revision: Change = load(repo, &rescue.created[0]);
            let mut files = Files::new();
            read_tree(repo, &revision.tree, "", &mut files);
            prop_assert_eq!(&files, expected, "staged tree not rescued: {:?}", case);
        }
        Ok(())
    })
}

fn check_index(
    sor: &Sor,
    old_head: &[u8],
    skip: &BTreeSet<String>,
    case: &Case,
) -> Result<Vec<u8>, TestCaseError> {
    let head = git_ok(sor, &["rev-parse", "--verify", "HEAD"]);
    prop_assert_ne!(head.as_slice(), old_head, "HEAD did not move: {:?}", case);
    let diff = staged_diff(sor);
    prop_assert!(
        diff.is_empty(),
        "index differs from HEAD: {:?}: {:?}",
        case,
        diff
    );
    prop_assert_eq!(&skip_paths(sor), skip, "skip-worktree bits: {:?}", case);
    Ok(head)
}

fn run_case(case: &Case, keys: &Sor) -> Result<(), TestCaseError> {
    let sor = Sor::sharing_keys("git-index-prop", keys);
    colocated(&sor);
    let base: Files = [
        EDIT,
        REMOVE,
        UNMATERIALIZED,
        PENDING,
        "docs/keep.txt",
        "src/keep.txt",
    ]
    .into_iter()
    .map(|path| {
        (
            path.to_owned(),
            format!("base {path} {:016x}\n", case.seed).into_bytes(),
        )
    })
    .collect();
    for (path, bytes) in &base {
        write(&sor, path, bytes);
    }
    git_ok(&sor, &["add", "--", "."]);
    check_unmoved_export(&sor);
    sor_ok(&sor, &["save", "-m", "base"]);
    let old_head = git_ok(&sor, &["rev-parse", "--verify", "HEAD"]);
    let old_tree = git_ok(&sor, &["rev-parse", "--verify", "HEAD^{tree}"]);
    let sparse = set_sparse_checkout(&sor, case.cone);
    let read_only = leave_checkout_records(&sor, case);

    let mut staged = base.clone();
    if case.staging != Staging::OldHead {
        let bytes = format!("staged edit {:016x}\n", case.seed).into_bytes();
        write(&sor, EDIT, &bytes);
        staged.insert(EDIT.to_owned(), bytes);
        let mut paths = vec!["add", "--", EDIT];
        if case.change_paths {
            let bytes = format!("staged addition {:016x}\n", case.seed).into_bytes();
            write(&sor, ADD, &bytes);
            fs::remove_file(sor.work().join(REMOVE)).unwrap();
            staged.insert(ADD.to_owned(), bytes);
            staged.remove(REMOVE);
            paths.extend([ADD, REMOVE]);
        }
        git_ok(&sor, &paths);
    }
    if case.staging != Staging::WorkingCopy {
        write(
            &sor,
            EDIT,
            format!("working edit {:016x}\n", case.seed).as_bytes(),
        );
        if case.staging == Staging::IndexOnly && case.change_paths {
            fs::remove_file(sor.work().join(ADD)).unwrap();
            write(&sor, REMOVE, &base[REMOVE]);
        }
    }

    let staged_tree = git_ok(&sor, &["write-tree"]);
    prop_assert_eq!(
        staged_tree == old_tree,
        case.staging == Staging::OldHead,
        "{:?}",
        case
    );
    let op_count = inspect(&sor, |_, idx| idx.ops().len());
    let rescue = case.staging == Staging::IndexOnly;
    if rescue {
        save_checking_rescue_order(&sor);
    } else {
        sor_ok(&sor, &SAVE_ADVANCE);
    }
    let mut expected_skip = sparse.clone();
    expected_skip.insert(UNMATERIALIZED.to_owned());
    if case.pending {
        expected_skip.insert(PENDING.to_owned());
    }
    let new_head = check_index(&sor, &old_head, &expected_skip, case)?;
    let new_tree = git_ok(&sor, &["rev-parse", "--verify", "HEAD^{tree}"]);
    prop_assert_eq!(
        staged_tree == new_tree,
        case.staging == Staging::WorkingCopy,
        "{:?}",
        case
    );
    check_rescues(&sor, op_count, rescue.then_some(&staged), case)?;

    drop(read_only);
    rematerialize(&sor, &base);
    sor_ok(&sor, &["save", "--allow-empty", "-m", "normal paths again"]);
    check_index(&sor, &new_head, &sparse, case)?;
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    prop_assert!(
        pqvcs_cli::git::index::bridge_marked(&repo)
            .unwrap()
            .is_empty(),
        "stale Bridge marks: {:?}",
        case
    );
    Ok(())
}

#[cfg(not(feature = "fault-injection"))]
fn save_checking_rescue_order(sor: &Sor) {
    sor_ok(sor, &SAVE_ADVANCE);
}

#[cfg(feature = "fault-injection")]
const ORDER_CHILD: &str = "ORD_PROP_11_ORDER_CHILD";

#[cfg(feature = "fault-injection")]
fn save_checking_rescue_order(sor: &Sor) {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    let args = [
        "--exact",
        "prop_git_index::rescue_order_child",
        "--nocapture",
    ];
    command
        .args(args)
        .current_dir(sor.work())
        .env("PQVCS_KEY_DIR", sor.key_dir())
        .env("PQVCS_SIGN_KEY_DIR", sor.sign_key_dir())
        .env(ORDER_CHILD, "1");
    isolate_git(&mut command, sor);
    command.env_remove("ORD_GIT");
    let output = checked(command.output().unwrap(), "rescue order child", &args);
    assert!(String::from_utf8_lossy(&output).contains("rescue order checked"));
}

#[cfg(feature = "fault-injection")]
#[test]
fn rescue_order_child() {
    use std::cell::Cell;
    use std::rc::Rc;

    use pqvcs_cli::commands::save::{save, SaveArgs};
    use pqvcs_cli::commands::RunContext;
    use pqvcs_cli::git::sync::fault::{self, Point};
    use pqvcs_kernel::log::OpLogFile;
    use pqvcs_kernel::record::LocalOperationRecord;

    if std::env::var_os(ORDER_CHILD).is_none() {
        return;
    }
    let index = || {
        let args = [
            "-c",
            "core.sparseCheckout=false",
            "ls-files",
            "--stage",
            "-t",
            "-z",
        ];
        let output = std::process::Command::new("git")
            .args(args)
            .output()
            .unwrap();
        checked(output, "git", &args)
    };
    let before = index();
    let seen = Rc::new(Cell::new(false));
    let observed = Rc::clone(&seen);
    fault::set(move |point| {
        if matches!(point, Point::RescueRecorded) {
            assert!(!observed.replace(true));
            let (log, report) = OpLogFile::open_read_only(".sor/oplog").unwrap();
            assert_eq!(report.unrecovered_tail_bytes, 0);
            let op = log
                .records()
                .last()
                .unwrap()
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            assert_eq!(op.operation_type, op_type::RESCUE);
            assert_eq!(
                index(),
                before,
                "index reset before the rescue was recorded"
            );
        }
        false
    });
    let ctx = RunContext::current().unwrap();
    let result = save(
        &SaveArgs {
            message: Some(SAVE_ADVANCE[2].to_owned()),
            include: vec![],
            allow_empty: false,
        },
        &ctx,
    );
    fault::clear();
    result.unwrap();
    assert!(seen.get(), "rescue boundary did not fire");
    println!("rescue order checked");
}

const INDEX_SHARD_SEEDS: [u64; 8] = [
    0x74be_18c3_5ad0_962f,
    0xc905_3e7a_481b_d682,
    0x2861_fab4_07ce_593d,
    0xae53_790c_d2f6_4180,
    0x5d19_a648_c3b7_20e5,
    0xf084_2c5e_916a_b739,
    0x3a72_85df_6e04_c19b,
    0x86cf_4017_b5d2_e846,
];

// Stagger the 13-case remainder onto shards 2..5 so no shard carries all three
// 13-case heavy suites across prop_git_export (0..3), prop_git_import (4..7),
// and prop_git_index (2..5).
const INDEX_SHARD_OFFSET: usize = 2;

fn index_follows_head_and_staged_work_is_rescued_shard(shard: usize) {
    let count = u32::try_from(
        common::shard_indices_with_offset(
            common::cases(100),
            shard,
            INDEX_SHARD_SEEDS.len(),
            INDEX_SHARD_OFFSET,
        )
        .len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let keys = Sor::key_holder("git-index-keys");
    common::run_property_shard(count, INDEX_SHARD_SEEDS[shard], case_input, |case| {
        run_case(case, &keys)
    })
    .unwrap_or_else(|failure| panic!("{failure}"));
}

// Feature: m3-colocated-git, Property 11: The index follows HEAD and staged work is rescued
//
// 100 cases, sharing one Device_Key per shard and run in parallel.
#[test]
fn index_follows_head_and_staged_work_is_rescued_shard_0() {
    index_follows_head_and_staged_work_is_rescued_shard(0);
}

#[test]
fn index_follows_head_and_staged_work_is_rescued_shard_1() {
    index_follows_head_and_staged_work_is_rescued_shard(1);
}

#[test]
fn index_follows_head_and_staged_work_is_rescued_shard_2() {
    index_follows_head_and_staged_work_is_rescued_shard(2);
}

#[test]
fn index_follows_head_and_staged_work_is_rescued_shard_3() {
    index_follows_head_and_staged_work_is_rescued_shard(3);
}

#[test]
fn index_follows_head_and_staged_work_is_rescued_shard_4() {
    index_follows_head_and_staged_work_is_rescued_shard(4);
}

#[test]
fn index_follows_head_and_staged_work_is_rescued_shard_5() {
    index_follows_head_and_staged_work_is_rescued_shard(5);
}

#[test]
fn index_follows_head_and_staged_work_is_rescued_shard_6() {
    index_follows_head_and_staged_work_is_rescued_shard(6);
}

#[test]
fn index_follows_head_and_staged_work_is_rescued_shard_7() {
    index_follows_head_and_staged_work_is_rescued_shard(7);
}
