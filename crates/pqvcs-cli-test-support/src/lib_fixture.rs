//! Library-level repository and Git environment fixtures for external
//! public-API unit tests relocated from `crates/pqvcs-cli/src/`.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
pub use pqvcs_cli::test_env::{apply_to_command, EnvGuard};
use pqvcs_cli::wc::checkout::{self, CheckoutReport};
use pqvcs_cli::wc::scan::{snapshot_with, SnapshotReport};
use pqvcs_cli::wc::state::Entry;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

static OPS_COUNTER: AtomicU64 = AtomicU64::new(0);
static GIT_COUNTER: AtomicU64 = AtomicU64::new(0);
static SHARED_DEVICE: LazyLock<Signer> =
    LazyLock::new(|| Signer::Device(KeyPair::generate(Profile::Default).unwrap()));

/// Returns a process-wide read-only device [`Signer`] initialized once per test
/// binary, avoiding per-fixture ML-DSA-65 key generation.
pub fn shared_device_signer() -> &'static Signer {
    &SHARED_DEVICE
}

/// A temporary directory for library-level repository tests, removed on drop.
#[derive(Debug)]
pub struct OpsTestDir(pub PathBuf);

impl OpsTestDir {
    pub fn new() -> Self {
        Self::new_named("ord-ops-ext")
    }

    pub fn new_named(prefix: &str) -> Self {
        pqvcs_cli::register_runtime_hooks();
        let n = OPS_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = pqvcs_cli::test_tmp::temp_root().join(format!(
            "{prefix}-{}-{n}-{}",
            std::process::id(),
            hex::encode(ChangeId::random().unwrap().0)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Default for OpsTestDir {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for OpsTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// An initialized repository with an open [`OpIndex`] and device [`Signer`].
pub struct Fixture {
    pub _dir: OpsTestDir,
    pub repo: Repo,
    pub idx: OpIndex,
    pub device: &'static Signer,
}

pub fn fixture() -> Fixture {
    let dir = OpsTestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let device = shared_device_signer();
    Fixture {
        _dir: dir,
        repo,
        idx,
        device,
    }
}

/// Stores a Revision of `id` with `parent` and an empty Tree.
pub fn revision(
    repo: &Repo,
    id: ChangeId,
    parent: Option<&ObjectId>,
    description: &[u8],
) -> ObjectId {
    let store = repo.store();
    let tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id,
        parents: parent.into_iter().cloned().collect(),
        predecessors: vec![],
        tree,
        description: description.to_vec(),
        time: 0,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

/// A View with the Working_Copy_Change at `wc` and `main` at `main`.
pub fn view(wc: &ObjectId, main: Option<&ObjectId>) -> View {
    let branches = main.map(|m| (b"main".to_vec(), m.clone())).into_iter();
    View::new(wc.clone(), branches.collect()).unwrap()
}

/// Records init with one Revision, as `ord init` would. Returns it.
pub fn init(f: &mut Fixture) -> ObjectId {
    let rev = revision(&f.repo, ChangeId::random().unwrap(), None, b"");
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::INIT,
        &view(&rev, None),
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    rev
}

/// Records a snapshot that gives a new Revision of `change`. Returns (Op_ID, Revision).
pub fn snapshot(f: &mut Fixture, change: ChangeId, tag: &[u8]) -> (ObjectId, ObjectId) {
    let rev = revision(&f.repo, change, None, tag);
    let op = record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SNAPSHOT,
        &view(&rev, None),
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    (op, rev)
}

/// Records an undo naming `target`, with the View before `target`.
pub fn undo(f: &mut Fixture, target: &ObjectId) -> ObjectId {
    let before = f.idx.by_id(target).unwrap().input_view.clone().unwrap();
    let bytes = f.repo.store().get(&before).unwrap();
    let v = View::decode(&bytes).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::UNDO,
        &v,
        &[],
        Some(target),
    )
    .unwrap()
}

const ISOLATED_REMOVED_VARS: &[&str] = &[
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
];

/// A temporary directory for Git-binary tests, removed on drop.
#[derive(Debug)]
pub struct GitTestDir(PathBuf);

impl GitTestDir {
    /// Creates a unique directory removed on drop. On Linux, places it under
    /// `/dev/shm` when `/dev/shm` exists and is writable unless
    /// `ORD_TEST_DISK_TMP` is set, falling back to [`Self::new_executable`].
    pub fn new(name: &str) -> Self {
        pqvcs_cli::register_runtime_hooks();
        let n = GIT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = pqvcs_cli::test_tmp::temp_root()
            .join(format!("pqvcs-git-ext-{}-{n}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        if fs::create_dir_all(&path).is_ok() {
            return Self(path);
        }
        Self::new_executable(name)
    }

    /// Creates a disk-backed directory under `executable_root()` so fixture
    /// scripts and Git hooks can execute even when Linux `/dev/shm` is mounted
    /// `noexec`.
    pub fn new_executable(name: &str) -> Self {
        pqvcs_cli::register_runtime_hooks();
        let n = GIT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = pqvcs_cli::test_tmp::executable_root()
            .join(format!("pqvcs-git-ext-{}-{n}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for GitTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes a fake Git script and returns its path.
pub fn fake_git(dir: &Path, name: &str, _unix: &str, _windows: &str) -> PathBuf {
    #[cfg(windows)]
    let path = dir.join(format!("{name}.bat"));
    #[cfg(not(windows))]
    let path = dir.join(name);
    #[cfg(windows)]
    fs::write(&path, _windows).unwrap();
    #[cfg(not(windows))]
    {
        fs::write(&path, _unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

/// Points Git's user configuration at `home` and clears repository-directing variables.
pub fn isolate_git_env(env: &mut EnvGuard, home: &Path) {
    env.set("HOME", home);
    env.set("USERPROFILE", home);
    env.set("XDG_CONFIG_HOME", home.join(".config"));
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    env.set("GIT_AUTHOR_NAME", "Ord Test Author");
    env.set("GIT_AUTHOR_EMAIL", "author@ord.invalid");
    env.set("GIT_COMMITTER_NAME", "Ord Test Committer");
    env.set("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in ISOLATED_REMOVED_VARS {
        env.remove(variable);
    }
}

/// Runs the real Git binary in a scratch repository with thread-local env overrides.
pub fn real_git(dir: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(crate::git::git_executable());
    apply_to_command(&mut command);
    command.current_dir(dir).args(args).output().unwrap()
}

/// Flattens a hierarchical `Tree` into a path-to-`Entry` map, preserving opaque
/// directories (whose target is not a `Tree`) as entries.
pub fn flatten_tree(
    store: &dyn ObjectStore,
    tree: &Tree,
    prefix: &[u8],
    out: &mut std::collections::BTreeMap<Vec<u8>, pqvcs_cli::wc::state::Entry>,
) {
    for entry in tree.entries() {
        let mut path = prefix.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&entry.name);
        if entry.kind == pqvcs_kernel::history::EntryKind::Directory
            && let Ok(bytes) = store.get(&entry.target)
            && let Ok(sub) = Tree::decode(&bytes)
        {
            flatten_tree(store, &sub, &path, out);
            continue;
        }
        out.insert(
            path,
            pqvcs_cli::wc::state::Entry {
                kind: entry.kind,
                target: entry.target.clone(),
            },
        );
    }
}

/// Single-quotes a path for a Unix shell script.
#[cfg(not(windows))]
pub fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

/// Creates a [`Fixture`] with an initial `INIT` Operation recorded.
pub fn setup() -> Fixture {
    let mut f = fixture();
    init(&mut f);
    f
}

/// Creates a [`Fixture`] under a named directory's `wc/` subdirectory with an
/// initial `INIT` Operation recorded.
pub fn setup_named(name: &str) -> Fixture {
    let dir = OpsTestDir::new_named(name);
    let wc = dir.0.join("wc");
    fs::create_dir(&wc).unwrap();
    let repo = Repo::init(&wc, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let device = shared_device_signer();
    let mut f = Fixture {
        _dir: dir,
        repo,
        idx,
        device,
    };
    init(&mut f);
    f
}

/// Returns the working-copy root directory for `f`.
pub fn root(f: &Fixture) -> PathBuf {
    f.repo.root().to_path_buf()
}

/// Writes `bytes` to `root(f).join(path)`, creating parent directories as needed.
pub fn write(f: &Fixture, path: &str, bytes: &[u8]) {
    let p = root(f).join(path);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

/// Reads `root(f).join(path)` if it exists.
pub fn read(f: &Fixture, path: &str) -> Option<Vec<u8>> {
    fs::read(root(f).join(path)).ok()
}

/// Snapshots the working copy and returns the [`SnapshotReport`].
pub fn snap_report(f: &mut Fixture) -> SnapshotReport {
    pqvcs_cli::register_runtime_hooks();
    snapshot_with(&f.repo, &mut f.idx, f.device, &[]).unwrap()
}

/// Snapshots the working copy and returns whether an Operation was recorded.
pub fn snap_changed(f: &mut Fixture) -> bool {
    snap_report(f).op.is_some()
}

/// Stores `bytes` as a file in `f`'s object store using the repository's hash algorithm.
pub fn blob(f: &Fixture, bytes: &[u8]) -> ObjectId {
    store_file(
        f.repo.store(),
        f.repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

/// Stores `bytes` as a regular file [`Entry`] in `f`'s object store.
pub fn file_entry(f: &Fixture, bytes: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: blob(f, bytes),
    }
}

/// Returns the current working-copy [`Tree`] [`ObjectId`].
pub fn current_tree(f: &Fixture) -> ObjectId {
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    Change::decode(&store.get(&view.working_copy).unwrap())
        .unwrap()
        .tree
}

/// Records a restore marker and `RESTORE` Operation targeting `to`, returning the
/// previous working-copy Tree ID.
pub fn record_restore(f: &mut Fixture, to: &ObjectId) -> ObjectId {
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
    from
}

/// Asserts that no `.ord-tmp-` temporary files remain under `dir` (skipping `.ord`).
pub fn assert_no_temp_files(dir: &Path) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".ord-tmp-"), "temporary file left: {name}");
        let ft = e.file_type().unwrap();
        if ft.is_dir() && !ft.is_symlink() && name != ".ord" {
            assert_no_temp_files(&e.path());
        }
    }
}

/// Runs a full restore + checkout to `to` and asserts no marker or temp files remain.
pub fn go(f: &mut Fixture, to: &ObjectId) -> CheckoutReport {
    let from = record_restore(f, to);
    let report = checkout::checkout(&f.repo, &mut f.idx, f.device, &from, to).unwrap();
    assert!(!checkout::marker_path(&f.repo).exists());
    assert_no_temp_files(&root(f));
    report
}
