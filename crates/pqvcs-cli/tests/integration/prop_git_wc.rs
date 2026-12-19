// Feature: m3-colocated-git, Property 16: Git working-copy states are never recorded as changes
//!
//! Real Git checks out a small tree in which symlinks are files, submodules are
//! uninitialized and sparse-checkout paths are absent. Snapshots must keep
//! those Tree_Entries, and a HEAD-moving import must keep exactly the checkout
//! records whose entries the new Tree still shares (Requirements 11.1, 11.2,
//! 11.3, 9.8 and 9.9).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use pqvcs_cli::git::{colocate, import};
use pqvcs_cli::keys::{device_signer, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::{apply_to_command, EnvGuard};
use pqvcs_cli::wc::scan;
use pqvcs_cli::wc::state::{reason, Entry, PathState, WcRecord, WcState};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;
use proptest::prelude::*;
use proptest::test_runner::{RngSeed, TestRunner};

use crate::common::{checked, TestDir};

const CASES: u32 = 100;
const KEEP_U: &[u8] = b"keep-u.txt";
const KEEP_P: &[u8] = b"keep-p.txt";
const DROP_U: &[u8] = b"drop-u.txt";
const DROP_P: &[u8] = b"drop-p.txt";
const DROP_C: &[u8] = b"sparse/data.txt";

/// Both symlink positions the cases choose from. `core.symlinks=false` makes
/// Git write each as a plain file holding exactly these target bytes.
const SYMLINK_ENTRIES: [(&str, &str); 2] = [("link", "../beta target"), ("in/link", "in/keep.txt")];
/// Two distinct, nonzero commit IDs. A gitlink object need not exist in the
/// superproject, just as the commit of an uninitialized submodule is absent.
const SUBMODULE_ENTRIES: [(&str, &str); 2] = [
    ("sub", "1111111111111111111111111111111111111111"),
    ("in/sub", "2222222222222222222222222222222222222222"),
];
const SPARSE_PATHS: [&str; 2] = ["sparse/data.txt", "sparse/nested/data.txt"];

/// Isolates Git exactly as `tests/integration/git_common.rs` does for child
/// processes, but in this process because the test calls the library directly.
/// Fixed author and committer times make the child commit for each drop mode
/// byte-identical in every case, so the fixture can carry the objects Import
/// will write without changing what Import has to construct.
fn isolate_git_env(env: &mut EnvGuard, home: &Path) {
    env.set("HOME", home);
    env.set("USERPROFILE", home);
    env.set("XDG_CONFIG_HOME", home.join(".config"));
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    env.set("LC_ALL", "C");
    env.set("GIT_AUTHOR_NAME", "Sor Test Author");
    env.set("GIT_AUTHOR_EMAIL", "author@ord.invalid");
    env.set("GIT_COMMITTER_NAME", "Sor Test Committer");
    env.set("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    env.set("GIT_AUTHOR_DATE", "1234567890 +0000");
    env.set("GIT_COMMITTER_DATE", "1234567890 +0000");
    for variable in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        "GIT_REPLACE_REF_BASE",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_DEFAULT_HASH",
        "GIT_DEFAULT_REF_FORMAT",
        "GIT_TEMPLATE_DIR",
        "ORD_AGENT_KEY",
        "ORD_AGENT_RUN",
        "ORD_GIT",
        "ORD_TEST_IMPORT_LIMIT",
    ] {
        env.remove(variable);
    }
}

fn git(work: &Path, args: &[&str]) -> Vec<u8> {
    let mut command = Command::new("git");
    apply_to_command(&mut command);
    let output = command
        .current_dir(work)
        .args(args)
        .output()
        .expect("run Git in the scratch repository");
    checked(output, "git", args)
}

fn write(root: &Path, path: &str, bytes: &[u8]) {
    let abs = root.join(path);
    if let Some(parent) = abs.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(abs, bytes).unwrap();
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let source = entry.path();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_dir(&source, &target);
        } else if kind.is_file() {
            fs::copy(&source, &target).unwrap();
        }
    }
}

/// Copies object files missing from `to`. Identical existing files are left
/// alone: object paths are content addresses, so an existing file is the same
/// object by construction.
fn copy_missing(from: &Path, to: &Path) {
    if !from.is_dir() {
        return;
    }
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let source = entry.path();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_missing(&source, &target);
        } else if kind.is_file() && !target.exists() {
            fs::copy(&source, &target).unwrap();
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum DropMode {
    Remove,
    Change,
}

#[derive(Debug)]
struct Case {
    seed: u64,
    symlink: usize,
    submodule: usize,
    sparse: usize,
    perturb: u8,
    snapshots: u8,
    drop_mode: DropMode,
}

fn case_input() -> impl Strategy<Value = Case> {
    (
        any::<u64>(),
        prop::sample::select(vec![0_usize, 1]),
        prop::sample::select(vec![0_usize, 1]),
        prop::sample::select(vec![0_usize, 1]),
        any::<u8>(),
        prop::sample::select(vec![2_u8, 3, 4]),
        prop::sample::select(vec![DropMode::Remove, DropMode::Change]),
    )
        .prop_map(
            |(seed, symlink, submodule, sparse, perturb, snapshots, drop_mode)| Case {
                seed,
                symlink,
                submodule,
                sparse,
                perturb,
                snapshots,
                drop_mode,
            },
        )
}

fn store<T: Canonical>(repo: &Repo, object: &T) -> ObjectId {
    repo.store().put(&object.encode().unwrap()).unwrap()
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn flatten_into(repo: &Repo, tree: &ObjectId, prefix: &[u8], out: &mut BTreeMap<Vec<u8>, Entry>) {
    let tree: Tree = load(repo, tree);
    for entry in tree.entries() {
        let mut path = prefix.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&entry.name);
        out.insert(
            path.clone(),
            Entry {
                kind: entry.kind,
                target: entry.target.clone(),
            },
        );
        if entry.kind == EntryKind::Directory {
            flatten_into(repo, &entry.target, &path, out);
        }
    }
}

fn current_flat(repo: &Repo, idx: &OpIndex) -> BTreeMap<Vec<u8>, Entry> {
    let view_id = idx.current_view().unwrap().clone();
    let view: View = load(repo, &view_id);
    let change: Change = load(repo, &view.working_copy);
    let mut out = BTreeMap::new();
    flatten_into(repo, &change.tree, b"", &mut out);
    out
}

fn interesting_entries(
    flat: &BTreeMap<Vec<u8>, Entry>,
    paths: &[&str],
) -> BTreeMap<Vec<u8>, Entry> {
    paths
        .iter()
        .map(|path| {
            let key = path.as_bytes().to_vec();
            let entry = flat
                .get(&key)
                .unwrap_or_else(|| {
                    panic!(
                        "generated tree lacks {path}; flat paths: {:?}",
                        flat.keys()
                            .map(|p| String::from_utf8_lossy(p).into_owned())
                            .collect::<Vec<_>>()
                    )
                })
                .clone();
            (key, entry)
        })
        .collect()
}

fn init_sor(work: &Path, key_dir: &Path) -> (Repo, OpIndex, Signer) {
    let repo = Repo::init(work, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, report) = OpIndex::open(&repo).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    let key_store = KeyStore::file(key_dir);
    let mut notice = Vec::new();
    let signer = device_signer(&repo, &key_store, &mut notice).unwrap();

    let tree_id = store(&repo, &Tree::empty());
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: tree_id,
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let revision = store(&repo, &change);
    let view = View::new(revision.clone(), Vec::new()).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();

    colocate::colocate(&repo).unwrap();
    import::import(&repo, &mut idx, &signer).unwrap();
    (repo, idx, signer)
}

fn open_sor(work: &Path, key_dir: &Path) -> (Repo, OpIndex, Signer) {
    let repo = Repo::open(work, LockMode::Write).unwrap();
    let (idx, report) = OpIndex::open(&repo).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    let key_store = KeyStore::file(key_dir);
    let mut notice = Vec::new();
    let signer = device_signer(&repo, &key_store, &mut notice).unwrap();
    (repo, idx, signer)
}

/// Regular files in the fixed fixture tree. Keeping it small is what lets 100
/// cases run in the lane's time budget; the variable part of a case is which
/// of the fixture's Git-owned entries it perturbs and checks.
fn fixture_files() -> [(&'static str, &'static str); 6] {
    [
        ("keep-u.txt", "keep unmaterialized\n"),
        ("keep-p.txt", "keep pending\n"),
        ("drop-u.txt", "drop unmaterialized base\n"),
        ("drop-p.txt", "drop pending base\n"),
        ("sparse/data.txt", "sparse data\n"),
        ("sparse/nested/data.txt", "sparse nested data\n"),
    ]
}

fn hash_link_targets(work: &Path, scratch: &Path) -> Vec<String> {
    fs::create_dir_all(scratch).unwrap();
    let mut files = Vec::new();
    for (index, (_, target)) in SYMLINK_ENTRIES.iter().enumerate() {
        let file = scratch.join(format!("link-target-{index}"));
        fs::write(&file, target.as_bytes()).unwrap();
        files.push(file);
    }
    let mut args = vec![OsString::from("hash-object"), OsString::from("-w")];
    args.extend(files.iter().map(OsString::from));
    let mut command = Command::new("git");
    apply_to_command(&mut command);
    let output = command
        .current_dir(work)
        .args(&args)
        .output()
        .expect("hash fixture symlink targets");
    assert!(output.status.success(), "hash fixture targets: {output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Builds the fixed Git tree once. Every case copies this checkout, rather
/// than paying for a fresh Git repository and initial colocation import.
fn prepare_git_fixture(work: &Path, scratch: &Path) {
    fs::create_dir_all(work).unwrap();
    git(
        work,
        &["init", "--quiet", "--template=", "--initial-branch=main"],
    );
    for args in [
        &["config", "--local", "core.autocrlf", "false"][..],
        &["config", "--local", "core.symlinks", "false"][..],
        &["config", "--local", "core.filemode", "true"][..],
    ] {
        git(work, args);
    }

    let files = fixture_files();
    for (path, bytes) in &files {
        write(work, path, bytes.as_bytes());
    }
    let mut add = vec!["add", "--"];
    add.extend(files.iter().map(|(path, _)| *path));
    git(work, &add);

    let link_blobs = hash_link_targets(work, scratch);
    let mut cacheinfo = Vec::new();
    for (index, (path, _)) in SYMLINK_ENTRIES.iter().enumerate() {
        cacheinfo.push(format!("120000,{},{path}", link_blobs[index]));
    }
    for (path, commit) in SUBMODULE_ENTRIES {
        cacheinfo.push(format!("160000,{commit},{path}"));
    }
    let mut args = vec!["update-index", "--add"];
    for spec in &cacheinfo {
        args.push("--cacheinfo");
        args.push(spec);
    }
    git(work, &args);
    git(work, &["commit", "--quiet", "-m", "base tree"]);

    git(work, &["sparse-checkout", "set", "--cone", "in"]);
    // Sparse-checkout does not necessarily materialize cacheinfo entries that
    // were never present in the work tree. A real forced checkout writes the
    // symlink in core.symlinks=false form while still honoring skip-worktree.
    git(work, &["checkout", "-f", "HEAD"]);

    for (path, target) in SYMLINK_ENTRIES {
        let placeholder = work.join(path);
        assert_eq!(
            fs::read(&placeholder).unwrap(),
            target.as_bytes(),
            "Git did not write symlink placeholder {path}",
        );
    }
    for path in SPARSE_PATHS {
        assert!(
            !work.join(path).exists(),
            "sparse-checkout left {path} in the working copy",
        );
    }
}

fn scan(repo: &Repo, idx: &mut OpIndex, signer: &Signer) {
    let report = scan::snapshot_with(repo, idx, signer, &[]).unwrap();
    assert!(report.too_large.is_empty(), "{:?}", report.too_large);
}

fn child_drop_bytes(path: &str) -> Vec<u8> {
    format!("{path} child\n").into_bytes()
}

fn child_commit(work: &Path, mode: DropMode) {
    for path in ["drop-u.txt", "drop-p.txt"] {
        match mode {
            DropMode::Remove => {
                let file = work.join(path);
                if file.exists() {
                    fs::remove_file(file).unwrap();
                }
            }
            DropMode::Change => write(work, path, &child_drop_bytes(path)),
        }
    }
    git(work, &["add", "-A", "--", "drop-u.txt", "drop-p.txt"]);
    git(work, &["commit", "--quiet", "-m", "move HEAD"]);
}

/// A fixture whose `.git` and `.sor` already hold the base import and the
/// objects the two deterministic child imports will construct. Copying it is
/// cheap; building it once keeps the required 100 cases inside the lane's
/// runtime budget without reducing the case count.
struct FixtureTemplate {
    _dir: TestDir,
    work: PathBuf,
    home: PathBuf,
}

fn probe_child_objects(clean: &Path, probe: &Path, key_dir: &Path, mode: DropMode) {
    copy_dir(clean, probe);
    let (repo, mut idx, signer) = open_sor(probe, key_dir);
    child_commit(probe, mode);
    import::import(&repo, &mut idx, &signer).unwrap();
    copy_missing(&probe.join(".sor/objects"), &clean.join(".sor/objects"));
    copy_missing(&probe.join(".git/objects"), &clean.join(".git/objects"));
}

fn make_fixture(key_dir: &Path) -> FixtureTemplate {
    let dir = TestDir::new("git-wc-fixture");
    let home = dir.path().join("home");
    let base = dir.path().join("base");
    fs::create_dir_all(&home).unwrap();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &home);

    prepare_git_fixture(&base, &dir.path().join("link-scratch"));
    {
        let (repo, mut idx, signer) = init_sor(&base, key_dir);
        scan(&repo, &mut idx, &signer);
        let flat = current_flat(&repo, &idx);
        seed_wc_state(&repo, &flat);
    }

    let clean = dir.path().join("clean");
    copy_dir(&base, &clean);
    // Run both deterministic child shapes once in copies of the clean fixture.
    // Their constructed ord and Git objects are then copied back into the clean
    // object stores. The clean oplog and WC_State stay at the pre-import state,
    // so every case still performs and checks its own real HEAD-moving import;
    // existing content-addressed objects only remove repeated durable writes.
    for (name, mode) in [
        ("probe-remove", DropMode::Remove),
        ("probe-change", DropMode::Change),
    ] {
        probe_child_objects(&clean, &dir.path().join(name), key_dir, mode);
    }

    FixtureTemplate {
        _dir: dir,
        work: clean,
        home,
    }
}

fn symlink_target(path: &str) -> &'static [u8] {
    SYMLINK_ENTRIES
        .iter()
        .find(|(candidate, _)| *candidate == path)
        .map(|(_, target)| target.as_bytes())
        .unwrap_or_else(|| panic!("unknown fixture symlink {path}"))
}

fn perturb_git_states(work: &Path, case: &Case, round: u8) {
    let symlink_path = SYMLINK_ENTRIES[case.symlink].0;
    let submodule_path = SUBMODULE_ENTRIES[case.submodule].0;
    let sparse_path = SPARSE_PATHS[case.sparse];
    if case.perturb & 1 != 0 {
        // Exactly the bytes Git wrote for the link. Changing only the file's
        // metadata must not make the Snapshot mistake Git's placeholder for a
        // user-edited regular file.
        write(work, symlink_path, symlink_target(symlink_path));
    }
    if case.perturb & 2 != 0 {
        let sub = work.join(submodule_path);
        if sub.is_dir() {
            write(
                work,
                &format!("{submodule_path}/inner-{round}-{:016x}.txt", case.seed),
                b"inside an uninitialized submodule\n",
            );
        } else {
            write(
                work,
                submodule_path,
                b"a plain file replacing an uninitialized submodule\n",
            );
        }
    }
    if case.perturb & 4 != 0 {
        // Creating a file at a sparse path materializes it in Git (Git clears
        // the skip-worktree bit), so that would be a real user change rather
        // than a Git-owned working-copy state. The sparse property is that the
        // path continues to be absent; remove it defensively if an earlier
        // platform-specific checkout behavior did materialize it.
        let path = work.join(sparse_path);
        if path.is_file() {
            fs::remove_file(path).unwrap();
        }
    }
}

fn seed_wc_state(repo: &Repo, flat: &BTreeMap<Vec<u8>, Entry>) {
    let mut state = WcState::load(repo).unwrap();
    for (path, pending) in [
        (KEEP_U, false),
        (KEEP_P, true),
        (DROP_U, false),
        (DROP_P, true),
    ] {
        let entry = flat
            .get(path)
            .unwrap_or_else(|| panic!("base tree lacks {}", String::from_utf8_lossy(path)))
            .clone();
        let path_state = if pending {
            PathState::Pending {
                wanted: Some(entry.clone()),
                disk: entry.target.clone(),
                reason: reason::READ_ONLY.to_vec(),
            }
        } else {
            PathState::Unmaterialized {
                entry,
                reason: b"property test unmaterialized".to_vec(),
            }
        };
        state.records.insert(
            path.to_vec(),
            WcRecord {
                state: path_state,
                size: 0,
                mtime_ns: 0,
            },
        );
    }

    // A conflict record uses EntryKind::Conflict, which no imported Git tree
    // can hold, so Requirement 9.9 must always drop this record even when the
    // path still has a file in the child Tree. It is seeded at a sparse path:
    // Snapshot leaves Git's sparse state and its records alone, so the record
    // survives the repeated scans without becoming a conflict Tree_Entry. The
    // Unmaterialized and Pending records above give the positive and negative
    // sharing cases.
    let file_entry = flat.get(DROP_U).unwrap().clone();
    let side = ConflictSide::entry(EntryKind::File, file_entry.target.clone());
    let conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        base: side.clone(),
        current: side.clone(),
        other: side,
    };
    let conflict_id = store(repo, &conflict);
    state.records.insert(
        DROP_C.to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_id,
                written: None,
            },
            size: 0,
            mtime_ns: 0,
        },
    );
    state.save(repo).unwrap();
}

fn expected_special_paths() -> BTreeSet<Vec<u8>> {
    BTreeSet::from([
        KEEP_U.to_vec(),
        KEEP_P.to_vec(),
        b"sub".to_vec(),
        b"in/sub".to_vec(),
    ])
}

fn special_state_paths(state: &WcState) -> BTreeSet<Vec<u8>> {
    state
        .records
        .iter()
        .filter(|(_, record)| {
            matches!(
                record.state,
                PathState::Unmaterialized { .. }
                    | PathState::Pending { .. }
                    | PathState::ConflictWritten { .. }
            )
        })
        .map(|(path, _)| path.clone())
        .collect()
}

fn run_case(template: &FixtureTemplate, key_dir: &Path, case: &Case) -> Result<(), TestCaseError> {
    let dir = TestDir::new("git-wc-prop");
    let work = dir.path().join("work");
    copy_dir(&template.work, &work);
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &template.home);

    let (repo, mut idx, signer) = open_sor(&work, key_dir);
    let property_paths = [
        SYMLINK_ENTRIES[case.symlink].0,
        SUBMODULE_ENTRIES[case.submodule].0,
        SPARSE_PATHS[case.sparse],
    ];
    let before = current_flat(&repo, &idx);
    let expected = interesting_entries(&before, &property_paths);

    // A sequence of Snapshots, with noise at exactly the paths Git owns, must
    // never turn those working-copy states into recorded changes.
    for round in 0..case.snapshots {
        perturb_git_states(&work, case, round);
        scan(&repo, &mut idx, &signer);
        let now = current_flat(&repo, &idx);
        prop_assert_eq!(
            interesting_entries(&now, &property_paths),
            expected.clone(),
            "snapshot {} recorded a Git working-copy state: {:?}",
            round,
            case
        );
    }

    // The template carries all three special record kinds through the snapshot
    // sequence. Move HEAD on the Git side: the child keeps keep-* entries
    // bit-for-bit and removes or changes drop-*.
    let expected_special = expected_special_paths();
    child_commit(&work, case.drop_mode);
    import::import(&repo, &mut idx, &signer).unwrap();
    let after_import = current_flat(&repo, &idx);
    prop_assert_eq!(
        interesting_entries(&after_import, &property_paths),
        expected.clone(),
        "the HEAD-moving import changed a Git working-copy entry: {:?}",
        case
    );

    let filtered = WcState::load(&repo).unwrap();
    prop_assert_eq!(
        special_state_paths(&filtered),
        expected_special.clone(),
        "import did not keep exactly the shared checkout records: {:?}",
        case
    );

    scan(&repo, &mut idx, &signer);
    let after_snapshot = current_flat(&repo, &idx);
    prop_assert_eq!(
        interesting_entries(&after_snapshot, &property_paths),
        expected,
        "the snapshot after import recorded a Git working-copy state: {:?}",
        case
    );
    prop_assert_eq!(
        special_state_paths(&WcState::load(&repo).unwrap()),
        expected_special,
        "the snapshot after import resurrected or dropped checkout records: {:?}",
        case
    );
    Ok(())
}

const WC_SHARD_SEEDS: [u64; 8] = [
    0x2491_ab37_ce58_d0f6,
    0x77fe_05c1_9a38_b42d,
    0xbc63_d81e_50a7_2914,
    0x4095_e6cb_73f1_8a52,
    0xd318_47a2_6e9c_50fb,
    0x58a4_91df_2b60_c73e,
    0xef07_3c64_81d5_a928,
    0x16bc_70e9_4f23_d581,
];

fn wc_config(shard: usize, cases: u32) -> ProptestConfig {
    let mut config = ProptestConfig::with_cases(cases);
    config.rng_seed = RngSeed::Fixed(WC_SHARD_SEEDS[shard]);
    config.source_file = Some(file!());
    config
}

fn git_working_copy_states_are_never_recorded_as_changes_shard(shard: usize) {
    let cases = u32::try_from(
        crate::common::shard_indices(crate::common::cases(CASES), shard, WC_SHARD_SEEDS.len())
            .len(),
    )
    .expect("shard case count fits in u32");
    if cases == 0 {
        return;
    }
    // The fixture is built once per shard, with the same environment lock and
    // scratch isolation as the cases. Every later Git operation still runs real
    // Git in the case's own copied scratch repository.
    let key_root = TestDir::new("git-wc-keys");
    let key_dir = key_root.path().join("device-keys");
    let template = make_fixture(&key_dir);
    let mut runner = TestRunner::new(wc_config(shard, cases));
    runner
        .run(&case_input(), |case| run_case(&template, &key_dir, &case))
        .unwrap();
}

// Feature: m3-colocated-git, Property 16: Git working-copy states are never recorded as changes
#[test]
fn git_working_copy_states_are_never_recorded_as_changes_shard_0() {
    git_working_copy_states_are_never_recorded_as_changes_shard(0);
}

#[test]
fn git_working_copy_states_are_never_recorded_as_changes_shard_1() {
    git_working_copy_states_are_never_recorded_as_changes_shard(1);
}

#[test]
fn git_working_copy_states_are_never_recorded_as_changes_shard_2() {
    git_working_copy_states_are_never_recorded_as_changes_shard(2);
}

#[test]
fn git_working_copy_states_are_never_recorded_as_changes_shard_3() {
    git_working_copy_states_are_never_recorded_as_changes_shard(3);
}

#[test]
fn git_working_copy_states_are_never_recorded_as_changes_shard_4() {
    git_working_copy_states_are_never_recorded_as_changes_shard(4);
}

#[test]
fn git_working_copy_states_are_never_recorded_as_changes_shard_5() {
    git_working_copy_states_are_never_recorded_as_changes_shard(5);
}

#[test]
fn git_working_copy_states_are_never_recorded_as_changes_shard_6() {
    git_working_copy_states_are_never_recorded_as_changes_shard(6);
}

#[test]
fn git_working_copy_states_are_never_recorded_as_changes_shard_7() {
    git_working_copy_states_are_never_recorded_as_changes_shard(7);
}
