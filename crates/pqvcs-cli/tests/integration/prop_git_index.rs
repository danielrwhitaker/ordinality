// Feature: m3-colocated-git, Property 11: The index follows HEAD and staged work is rescued
//! Requirements 8.5, 8.6 and 8.7. Real Git supplies the index and tree
//! oracles; the signed Operation_Log identifies the rescued revision.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::state::{reason, PathState, WcState};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree};
use pqvcs_kernel::record::op_type;
use proptest::prelude::*;

#[cfg(feature = "fault-injection")]
use pqvcs_cli_test_support::checked;
#[cfg(feature = "fault-injection")]
use pqvcs_cli_test_support::git::isolate_git;
use pqvcs_cli_test_support::git::{git, init_git, RepoTemplate};
use pqvcs_cli_test_support::git::{git_ok, ord_ok};
use pqvcs_cli_test_support::{self as common, inspect_read_only_clean, load, OrdHarness};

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

fn colocated(ord: &OrdHarness) {
    init_git(ord, "false");
    ord_ok(ord, &["init", "--no-git"]);
    git_ok(
        ord,
        &["init", "--bare", "--quiet", "--template=", ".ord/.git"],
    );
    let work = ord.work();
    fs::create_dir_all(work.join(".ord/git/no-hooks")).unwrap();
    fs::create_dir_all(work.join(".git/info")).unwrap();
    fs::write(work.join(".git/info/exclude"), b"/.ord/\n").unwrap();
    fs::write(
        work.join(".ord/git/config"),
        b"format = 1\nobject_format = sha1\n",
    )
    .unwrap();
}

fn write(ord: &OrdHarness, path: &str, bytes: &[u8]) {
    let abs = ord.work().join(path);
    fs::create_dir_all(abs.parent().unwrap()).unwrap();
    fs::write(abs, bytes).unwrap();
}

fn staged_diff(ord: &OrdHarness) -> Vec<u8> {
    git_ok(ord, &["diff", "--cached", "--raw", "-z", "--no-ext-diff"])
}

/// Reads the saved bits before sparse mode can hide them for files that
/// exist on disk (e.g. a Pending path).
fn skip_paths(ord: &OrdHarness) -> BTreeSet<String> {
    let listing = git_ok(
        ord,
        &["-c", "core.sparseCheckout=false", "ls-files", "-t", "-z"],
    );
    listing
        .split(|&byte| byte == 0)
        .filter_map(|record| record.strip_prefix(b"S "))
        .map(|path| std::str::from_utf8(path).unwrap().to_owned())
        .collect()
}

/// The first sync really exports, but HEAD has no commit before or after it.
/// A nonempty index makes any attempted reset observable.
fn check_unmoved_export(ord: &OrdHarness) {
    let index = ord.work().join(".git/index");
    let before = fs::read(&index).unwrap();
    let diff = staged_diff(ord);
    assert!(!diff.is_empty());
    ord_ok(ord, &["git", "sync"]);
    assert_eq!(
        fs::read(index).unwrap(),
        before,
        "unmoved HEAD rewrote index"
    );
    let head = git(ord, ["rev-parse", "--verify", "--quiet", "HEAD"]);
    assert_eq!(
        head.status.code(),
        Some(1),
        "expected unborn HEAD: {head:?}"
    );
    inspect_read_only_clean(ord, |_, idx| {
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::GIT_EXPORT);
        assert!(!idx.ops().iter().any(|op| op.op_type == op_type::RESCUE));
    });
}

/// Until task 6.3, use Snapshot's nested-repo rule to retain absent sparse
/// entries without giving them a Bridge-owned Unmaterialized or Pending mark.
fn set_sparse_checkout(ord: &OrdHarness, cone: Option<&str>) -> BTreeSet<String> {
    let Some(cone) = cone else {
        return BTreeSet::new();
    };
    git_ok(ord, &["sparse-checkout", "init", "--cone"]);
    git_ok(ord, &["sparse-checkout", "set", cone]);
    let excluded = if cone == "docs" { "src" } else { "docs" };
    assert!(!ord.work().join(excluded).join("keep.txt").exists());
    fs::create_dir_all(ord.work().join(excluded).join(".git")).unwrap();
    let expected = BTreeSet::from([format!("{excluded}/keep.txt")]);
    let marked = skip_paths(ord);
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

fn leave_checkout_records(ord: &OrdHarness, case: &Case) -> Option<ReadOnly> {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let mut state = WcState::load(&repo).unwrap();
    let unmaterialized = state.records.get_mut(UNMATERIALIZED.as_bytes()).unwrap();
    unmaterialized.state = PathState::Unmaterialized {
        entry: unmaterialized.state.entry().unwrap(),
        reason: b"test checkout left path unwritten".to_vec(),
    };
    unmaterialized.size = 0;
    unmaterialized.mtime_ns = 0;
    fs::remove_file(ord.work().join(UNMATERIALIZED)).unwrap();
    let read_only = case.pending.then(|| {
        let disk_bytes = format!("blocked disk content {:016x}\n", case.seed);
        write(ord, PENDING, disk_bytes.as_bytes());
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
        ReadOnly::new(ord.work().join(PENDING))
    });
    state.save(&repo).unwrap();
    read_only
}

fn rematerialize(ord: &OrdHarness, base: &Files) {
    write(ord, UNMATERIALIZED, &base[UNMATERIALIZED]);
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let mut state = WcState::load(&repo).unwrap();
    let record = state.records.get_mut(UNMATERIALIZED.as_bytes()).unwrap();
    record.state = PathState::Normal(record.state.entry().unwrap());
    state.save(&repo).unwrap();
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
    ord: &OrdHarness,
    from: usize,
    expected: Option<&Files>,
    case: &Case,
) -> Result<(), TestCaseError> {
    inspect_read_only_clean(ord, |repo, idx| {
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

fn head_and_tree(ord: &OrdHarness) -> (String, String) {
    let out = git_ok(ord, &["rev-parse", "HEAD", "HEAD^{tree}"]);
    let text = std::str::from_utf8(&out).unwrap();
    let mut lines = text.lines();
    let head = lines.next().expect("HEAD oid").to_owned();
    let tree = lines.next().expect("HEAD^{tree} oid").to_owned();
    assert!(
        lines.next().is_none(),
        "unexpected rev-parse output: {text:?}"
    );
    assert_eq!(head.len(), 40, "unexpected HEAD oid: {head:?}");
    assert_eq!(tree.len(), 40, "unexpected HEAD^{{tree}} oid: {tree:?}");
    (head, tree)
}

fn check_index(
    ord: &OrdHarness,
    old_head: &str,
    skip: &BTreeSet<String>,
    case: &Case,
) -> Result<(String, String), TestCaseError> {
    let (head, tree) = head_and_tree(ord);
    prop_assert_ne!(head.as_str(), old_head, "HEAD did not move: {:?}", case);
    let diff = staged_diff(ord);
    prop_assert!(
        diff.is_empty(),
        "index differs from HEAD: {:?}: {:?}",
        case,
        diff
    );
    prop_assert_eq!(&skip_paths(ord), skip, "skip-worktree bits: {:?}", case);
    Ok((head, tree))
}

struct IndexTemplate {
    template: RepoTemplate,
    sparse: BTreeSet<String>,
}

struct ShardTemplates {
    base_files: Files,
    old_head: String,
    old_tree: String,
    full: IndexTemplate,
    docs: IndexTemplate,
    src: IndexTemplate,
}

impl ShardTemplates {
    fn new() -> Self {
        let base_files: Files = [
            EDIT,
            REMOVE,
            UNMATERIALIZED,
            PENDING,
            "docs/keep.txt",
            "src/keep.txt",
        ]
        .into_iter()
        .map(|path| (path.to_owned(), format!("base {path}\n").into_bytes()))
        .collect();

        let mut head_tree = None;
        let full_template = RepoTemplate::new("git-index-template", |ord| {
            colocated(ord);
            for (path, bytes) in &base_files {
                write(ord, path, bytes);
            }
            git_ok(ord, &["add", "--", "."]);
            check_unmoved_export(ord);
            ord_ok(ord, &["save", "-m", "base"]);
            head_tree = Some(head_and_tree(ord));
        });
        let (old_head, old_tree) = head_tree.expect("base template recorded HEAD and tree");

        let make_sparse = |cone: &'static str| {
            let mut sparse = None;
            let template = RepoTemplate::sharing_keys(
                &format!("git-index-template-{cone}"),
                full_template.ord(),
                |ord| {
                    common::fixture::copy_dir_linking_objects(
                        &full_template.ord().work(),
                        &ord.work(),
                    );
                    git_ok(ord, &["update-index", "-q", "--refresh"]);
                    sparse = Some(set_sparse_checkout(ord, Some(cone)));
                },
            );
            IndexTemplate {
                template,
                sparse: sparse.expect("sparse template recorded skip_paths"),
            }
        };
        let docs = make_sparse("docs");
        let src = make_sparse("src");
        let full = IndexTemplate {
            template: full_template,
            sparse: BTreeSet::new(),
        };

        Self {
            base_files,
            old_head,
            old_tree,
            full,
            docs,
            src,
        }
    }

    fn select(&self, cone: Option<&str>) -> &IndexTemplate {
        match cone {
            None => &self.full,
            Some("docs") => &self.docs,
            Some("src") => &self.src,
            Some(other) => panic!("unexpected sparse cone: {other}"),
        }
    }
}

fn run_case(case: &Case, templates: &ShardTemplates) -> Result<(), TestCaseError> {
    let variant = templates.select(case.cone);
    let ord = variant.template.instantiate("git-index-prop");
    let base = &templates.base_files;
    let old_head = templates.old_head.as_str();
    let old_tree = templates.old_tree.as_str();
    let sparse = &variant.sparse;
    let read_only = leave_checkout_records(&ord, case);

    let mut staged = base.clone();
    if case.staging != Staging::OldHead {
        let bytes = format!("staged edit {:016x}\n", case.seed).into_bytes();
        write(&ord, EDIT, &bytes);
        staged.insert(EDIT.to_owned(), bytes);
        let mut paths = vec!["add", "--", EDIT];
        if case.change_paths {
            let bytes = format!("staged addition {:016x}\n", case.seed).into_bytes();
            write(&ord, ADD, &bytes);
            fs::remove_file(ord.work().join(REMOVE)).unwrap();
            staged.insert(ADD.to_owned(), bytes);
            staged.remove(REMOVE);
            paths.extend([ADD, REMOVE]);
        }
        git_ok(&ord, &paths);
    }
    if case.staging != Staging::WorkingCopy {
        write(
            &ord,
            EDIT,
            format!("working edit {:016x}\n", case.seed).as_bytes(),
        );
        if case.staging == Staging::IndexOnly && case.change_paths {
            fs::remove_file(ord.work().join(ADD)).unwrap();
            write(&ord, REMOVE, &base[REMOVE]);
        }
    }

    let staged_tree = String::from_utf8(git_ok(&ord, &["write-tree"]))
        .unwrap()
        .trim_end()
        .to_owned();
    prop_assert_eq!(
        staged_tree == old_tree,
        case.staging == Staging::OldHead,
        "{:?}",
        case
    );
    let op_count = inspect_read_only_clean(&ord, |_, idx| idx.ops().len());
    let rescue = case.staging == Staging::IndexOnly;
    if rescue {
        save_checking_rescue_order(&ord);
    } else {
        ord_ok(&ord, &SAVE_ADVANCE);
    }
    let mut expected_skip = sparse.clone();
    expected_skip.insert(UNMATERIALIZED.to_owned());
    if case.pending {
        expected_skip.insert(PENDING.to_owned());
    }
    let (new_head, new_tree) = check_index(&ord, old_head, &expected_skip, case)?;
    prop_assert_eq!(
        staged_tree == new_tree,
        case.staging == Staging::WorkingCopy,
        "{:?}",
        case
    );
    check_rescues(&ord, op_count, rescue.then_some(&staged), case)?;

    drop(read_only);
    rematerialize(&ord, base);
    ord_ok(&ord, &["save", "--allow-empty", "-m", "normal paths again"]);
    check_index(&ord, &new_head, sparse, case)?;
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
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
fn save_checking_rescue_order(ord: &OrdHarness) {
    ord_ok(ord, &SAVE_ADVANCE);
}

#[cfg(feature = "fault-injection")]
const ORDER_CHILD: &str = "ORD_PROP_11_ORDER_CHILD";

#[cfg(feature = "fault-injection")]
fn save_checking_rescue_order(ord: &OrdHarness) {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    let args = [
        "--exact",
        "prop_git_index::rescue_order_child",
        "--nocapture",
    ];
    command
        .args(args)
        .current_dir(ord.work())
        .env("PQVCS_KEY_DIR", ord.key_dir())
        .env("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir())
        .env(ORDER_CHILD, "1");
    isolate_git(&mut command, ord);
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
        let output = std::process::Command::new(pqvcs_cli_test_support::git::git_executable())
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
            let (log, report) = OpLogFile::open_read_only(".ord/oplog").unwrap();
            assert_eq!(report.unrecovered_tail_bytes, 0);
            let op = log
                .get(log.len() - 1)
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
            no_verify: false,
            amend: false,
            verbose: false,
            patch: false,
            paths: Vec::new(),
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
fn index_follows_head_and_staged_work_is_rescued_shard(shard: usize) {
    let count = u32::try_from(
        common::shard_indices_with_offset(
            common::cases(100),
            shard,
            INDEX_SHARD_SEEDS.len(),
            common::shard_offset("prop_git_index"),
        )
        .len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let templates = ShardTemplates::new();
    common::run_property_shard(count, INDEX_SHARD_SEEDS[shard], case_input, |case| {
        run_case(case, &templates)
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
