//! Low-level test harness helpers for `pqvcs-cli-fault-tests`.
//!
//! Intentionally depends only on `pqvcs-cli-core`, `pqvcs-cli-wc`,
//! `pqvcs-cli-git`, `pqvcs-kernel`, and `pqvcs-keystore` so fault-injection
//! Clippy and test builds never pull in the higher-level CLI command crates.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};

use pqvcs_cli_core::head::{self, LocalHead};
use pqvcs_cli_core::keys::Signer;
use pqvcs_cli_core::ops::{self, OpIndex};
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::test_tmp;
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::{colocate, index};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::{device_entry_name, KeyStore};

static COUNTER: AtomicU64 = AtomicU64::new(0);
static SHARED_KEYS: LazyLock<OrdHarness> = LazyLock::new(|| OrdHarness::key_holder("shared-keys"));
static RESOLVED_GIT: LazyLock<PathBuf> = LazyLock::new(|| {
    let path =
        pqvcs_cli_git::git::binary::find_on_path().expect("Git executable not found on PATH");
    if path.is_absolute() {
        path
    } else {
        std::path::absolute(&path).unwrap_or(path)
    }
});
static ORD_FAULT_BIN: OnceLock<PathBuf> = OnceLock::new();

/// SplitMix64 PRNG matching `pqvcs_cli_test_support::Rng`.
#[derive(Clone, Copy)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }

    pub fn chance(&mut self, num: usize, den: usize) -> bool {
        self.below(den) < num
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// A unique temporary directory removed on drop.
pub struct TestDir(PathBuf);

impl TestDir {
    pub fn new(name: &str) -> Self {
        let root = test_tmp::temp_root();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = root.join(format!("pqvcs-fault-{name}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        if fs::create_dir_all(&p).is_ok() {
            return Self(p);
        }
        Self::new_on_disk(name)
    }

    pub fn new_on_disk(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = test_tmp::executable_root()
            .join(format!("pqvcs-fault-{name}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Joins a byte-slice directory `prefix` and entry `name` with `/`.
pub fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if !prefix.is_empty() {
        out.extend_from_slice(prefix);
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

/// Property test case count bounded by `PROPTEST_CASES` when set.
pub fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .filter(|&count| count > 0)
        .map_or(default, |count| count.min(default))
}

/// Partitions `0..total` into `shards` disjoint deterministic shards with remainder rotation.
pub fn shard_indices_with_offset(
    total: u32,
    shard: usize,
    shards: usize,
    offset: usize,
) -> Vec<u64> {
    assert!(shards > 0, "shard count must be positive");
    assert!(
        shard < shards,
        "shard index {shard} out of range for {shards} shards"
    );
    let rotated = (shard + shards - (offset % shards)) % shards;
    let start = u64::try_from(rotated).expect("shard index fits in u64");
    (start..u64::from(total)).step_by(shards).collect()
}

/// Remainder-rotation offset for fault-injection sharded property modules.
pub fn shard_offset(module: &str) -> usize {
    match module {
        "backend_prop_git_crash" => 0,
        "prop_checkout_safety" => 4,
        other => panic!("unknown fault sharded property module: {other}"),
    }
}

pub fn workers() -> usize {
    if let Some(override_count) = std::env::var_os("ORD_TEST_WORKERS")
        .as_deref()
        .and_then(|raw| raw.to_str())
        .and_then(|text| text.trim().parse::<usize>().ok())
        .filter(|&count| count > 0)
    {
        return override_count;
    }
    if std::env::var_os("NEXTEST").is_some_and(|value| !value.is_empty()) {
        return 1;
    }
    std::thread::available_parallelism()
        .ok()
        .map_or(4, |n| n.get().min(8))
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_string())
}

pub fn run_parallel<T, L, F>(items: &[T], label: L, run: F) -> Result<(), String>
where
    T: Sync,
    L: Fn(&T) -> String + Sync,
    F: Fn(&T) -> Result<(), String> + Sync,
{
    use std::panic::{catch_unwind, AssertUnwindSafe};

    let next = AtomicUsize::new(0);
    let failure: Mutex<Option<String>> = Mutex::new(None);
    let failed = || {
        failure
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some()
    };
    std::thread::scope(|scope| {
        for _ in 0..workers().min(items.len()) {
            scope.spawn(|| loop {
                if failed() {
                    break;
                }
                let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) else {
                    break;
                };
                let message = match catch_unwind(AssertUnwindSafe(|| run(item))) {
                    Ok(result) => result.err(),
                    Err(payload) => Some(format!("panic: {}", panic_text(&*payload))),
                };
                if let Some(message) = message {
                    let mut first = failure.lock().unwrap_or_else(|error| error.into_inner());
                    if first.is_none() {
                        *first = Some(format!("{}: {message}", label(item)));
                    }
                    break;
                }
            });
        }
    });
    match failure
        .into_inner()
        .unwrap_or_else(|error| error.into_inner())
    {
        Some(message) => Err(message),
        None => Ok(()),
    }
}

/// Resolves the `ord-fault` binary for subprocess execution.
///
/// Resolution order:
/// 1. `ORD_FAULT_BIN` environment variable (explicit path from CI/scripts).
/// 2. Sibling `ord-fault[.exe]` next to the test binary's `deps/` parent dir
///    (used when running from a nextest archive without Cargo).
/// 3. On-demand `cargo build --locked -p pqvcs-cli --bin ord-fault --features fault-injection`
///    into the active target directory so direct `cargo test` / `cargo nextest run`
///    invocations work without a manual pre-build step.
pub fn ord_fault_binary() -> &'static Path {
    ORD_FAULT_BIN
        .get_or_init(|| {
            if let Some(path) = std::env::var_os("ORD_FAULT_BIN").filter(|v| !v.is_empty()) {
                let bin = PathBuf::from(path);
                assert!(
                    bin.is_file(),
                    "configured ord-fault binary does not exist: {}",
                    bin.display()
                );
                return bin;
            }

            let exe_name = format!("ord-fault{}", std::env::consts::EXE_SUFFIX);
            let current_exe = std::env::current_exe().expect("resolve current test executable");
            for ancestor in current_exe.ancestors().skip(1) {
                let candidate = ancestor.join(&exe_name);
                if candidate.is_file() {
                    return candidate;
                }
            }

            let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(Path::parent)
                .expect("resolve workspace root from CARGO_MANIFEST_DIR");
            let target_dir = std::env::var_os("CARGO_TARGET_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    current_exe
                        .ancestors()
                        .skip(1)
                        .find(|dir| dir.join("CACHEDIR.TAG").is_file())
                        .map(Path::to_path_buf)
                })
                .unwrap_or_else(|| workspace_root.join("target"));
            let built = target_dir.join("debug").join(&exe_name);
            if built.is_file() {
                return built;
            }

            let manifest = workspace_root.join("Cargo.toml");
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let mut cmd = Command::new(cargo);
            cmd.args([
                "build",
                "--locked",
                "-p",
                "pqvcs-cli",
                "--bin",
                "ord-fault",
                "--features",
                "fault-injection",
            ])
            .arg("--manifest-path")
            .arg(&manifest)
            .arg("--target-dir")
            .arg(&target_dir);
            let status = cmd
                .status()
                .expect("failed to invoke cargo build for ord-fault (set ORD_FAULT_BIN to use a prebuilt binary)");
            assert!(
                status.success(),
                "cargo build -p pqvcs-cli --bin ord-fault --features fault-injection failed: {status}"
            );
            assert!(
                built.is_file(),
                "expected built ord-fault binary at {}",
                built.display()
            );
            built
        })
        .as_path()
}

/// Isolated test environment for `ord-fault` and Git commands.
pub struct OrdHarness {
    dir: TestDir,
    keys: Option<(PathBuf, PathBuf)>,
}

impl OrdHarness {
    pub fn new(name: &str) -> Self {
        let dir = TestDir::new(name);
        for sub in ["device-keys", "sign-keys", "work"] {
            let path = dir.path().join(sub);
            fs::create_dir_all(&path).unwrap();
            #[cfg(unix)]
            if sub != "work" {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        Self { dir, keys: None }
    }

    pub fn key_holder(name: &str) -> Self {
        let holder = Self::new(name);
        key_store(&holder)
            .load_or_create(
                device_entry_name(default_composite_algorithm()),
                Profile::Default,
            )
            .expect("create shared device key");
        holder
    }

    pub fn sharing_keys(name: &str, holder: &OrdHarness) -> Self {
        let dir = TestDir::new(name);
        fs::create_dir_all(dir.path().join("work")).unwrap();
        Self {
            dir,
            keys: Some((holder.key_dir(), holder.sign_key_dir())),
        }
    }

    pub fn shared(name: &str) -> Self {
        Self::sharing_keys(name, shared_keys())
    }

    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    pub fn work(&self) -> PathBuf {
        self.dir().join("work")
    }

    pub fn key_dir(&self) -> PathBuf {
        match &self.keys {
            Some((device, _)) => device.clone(),
            None => self.dir().join("device-keys"),
        }
    }

    pub fn sign_key_dir(&self) -> PathBuf {
        match &self.keys {
            Some((_, sign)) => sign.clone(),
            None => self.dir().join("sign-keys"),
        }
    }

    pub fn command<I, S>(&self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new(ord_fault_binary());
        cmd.args(args)
            .current_dir(self.work())
            .env("PQVCS_KEY_DIR", self.key_dir())
            .env("PQVCS_SIGN_KEY_DIR", self.sign_key_dir())
            .env("ORD_CONFIG_HOME", self.dir().join("config-home"))
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY");
        cmd
    }
}

pub fn shared_keys() -> &'static OrdHarness {
    &SHARED_KEYS
}

pub fn key_store(ord: &OrdHarness) -> KeyStore {
    KeyStore::file(ord.key_dir())
}

pub fn git_executable() -> &'static Path {
    RESOLVED_GIT.as_path()
}

pub fn isolate_git(command: &mut Command, ord: &OrdHarness) {
    command
        .env("HOME", ord.dir())
        .env("USERPROFILE", ord.dir())
        .env("XDG_CONFIG_HOME", ord.dir().join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .env("GIT_AUTHOR_NAME", "Ord Test Author")
        .env("GIT_AUTHOR_EMAIL", "author@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Ord Test Committer")
        .env("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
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
        "ORD_TEST_INDEX_RETRY_MS",
    ] {
        command.env_remove(variable);
    }
}

pub fn git(ord: &OrdHarness, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Output {
    let mut command = Command::new(git_executable());
    command.current_dir(ord.work()).args(args);
    isolate_git(&mut command, ord);
    command.output().expect("run Git in the scratch repository")
}

pub fn git_ok(ord: &OrdHarness, args: &[&str]) -> Vec<u8> {
    let out = git(ord, args);
    assert!(out.status.success(), "git {args:?} failed: {out:?}");
    out.stdout
}

pub fn git_text(ord: &OrdHarness, args: &[&str]) -> String {
    String::from_utf8(git_ok(ord, args))
        .unwrap()
        .trim_end_matches(['\r', '\n'])
        .to_owned()
}

pub fn init_git_on_branch(ord: &OrdHarness, branch: &str) {
    let args = ["init", "--quiet", "--template=", "-b", branch];
    let out = git(ord, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    OpenOptions::new()
        .append(true)
        .open(ord.work().join(".git/config"))
        .expect("open scratch .git/config")
        .write_all(b"\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n")
        .expect("append scratch .git/config");
}

pub fn init_git(ord: &OrdHarness, autocrlf: &str) {
    init_git_on_branch(ord, "main");
    OpenOptions::new()
        .append(true)
        .open(ord.work().join(".git/config"))
        .expect("open scratch .git/config")
        .write_all(format!("\n[core]\n\tautocrlf = {autocrlf}\n").as_bytes())
        .expect("append scratch .git/config");
}

pub fn ord_command(ord: &OrdHarness, args: &[&str]) -> Command {
    let mut command = ord.command(args);
    isolate_git(&mut command, ord);
    command.env_remove("ORD_GIT");
    command
}

pub fn ok(mut command: Command) -> Output {
    let out = command.output().expect("run ord-fault command");
    assert!(
        out.status.success(),
        "command failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

pub fn ord_ok(ord: &OrdHarness, args: &[&str]) -> Output {
    ok(ord_command(ord, args))
}

fn copy_dir_linking_objects(src: &Path, dst: &Path, in_objects: bool) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let ft = entry.file_type().unwrap();
        if ft.is_dir() {
            let child_in_objects = in_objects || name == OsStr::new("objects");
            copy_dir_linking_objects(&src_path, &dst_path, child_in_objects);
        } else if ft.is_file() {
            if in_objects && fs::hard_link(&src_path, &dst_path).is_ok() {
                continue;
            }
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

/// Pre-initialized template repository copied per test case.
pub struct RepoTemplate {
    ord: OrdHarness,
}

impl RepoTemplate {
    pub fn new(name: &str, init: impl FnOnce(&OrdHarness)) -> Self {
        let ord = OrdHarness::new(name);
        init(&ord);
        Self { ord }
    }

    pub fn sharing_keys(name: &str, keys: &OrdHarness, init: impl FnOnce(&OrdHarness)) -> Self {
        let ord = OrdHarness::sharing_keys(name, keys);
        init(&ord);
        Self { ord }
    }

    pub fn instantiate(&self, name: &str) -> OrdHarness {
        let ord = OrdHarness::sharing_keys(name, &self.ord);
        copy_dir_linking_objects(&self.ord.work(), &ord.work(), false);
        ord
    }
}

enum SyncPointBranch {
    DefaultMain,
    Attached {
        name: Vec<u8>,
        fallback_to_main: bool,
    },
    Detached,
}

fn attached_sync_point_branch(repo: &Repo, idx: &OpIndex) -> Result<SyncPointBranch, CliError> {
    let local_head = head::read(repo)?;
    if !colocate::is_colocated(repo) {
        return Ok(match local_head {
            Some(LocalHead::Attached(name)) => SyncPointBranch::Attached {
                name,
                fallback_to_main: false,
            },
            Some(LocalHead::Detached) => SyncPointBranch::Detached,
            None => SyncPointBranch::DefaultMain,
        });
    }
    let git_dir = colocate::resolve_git_dirs(repo.root())?.git_dir;
    let in_progress = index::in_progress(&git_dir)?.is_some();
    if let Some(local_head) = local_head {
        return Ok(match local_head {
            LocalHead::Attached(name) => SyncPointBranch::Attached {
                name,
                fallback_to_main: false,
            },
            LocalHead::Detached => SyncPointBranch::Detached,
        });
    }
    let fallback_state = if in_progress {
        SyncPointBranch::Detached
    } else {
        SyncPointBranch::DefaultMain
    };
    let Some(sync_id) = idx.git_syncs().last() else {
        return Ok(fallback_state);
    };
    let sync = GitSyncRecord::decode(&repo.store().get(sync_id)?).map_err(KernelError::from)?;
    match sync.head {
        HeadState::Detached(_) => Ok(SyncPointBranch::Detached),
        HeadState::Attached(head) | HeadState::Unborn(head) => {
            let Some(branch) = head.strip_prefix(b"refs/heads/") else {
                return Ok(fallback_state);
            };
            if branch.is_empty() {
                return Ok(fallback_state);
            }
            Ok(SyncPointBranch::Attached {
                name: branch.to_vec(),
                fallback_to_main: !in_progress,
            })
        }
    }
}

fn branch_to_move(
    view: &View,
    parent: Option<&ObjectId>,
    attached: &SyncPointBranch,
) -> Option<Vec<u8>> {
    let follows = |branch: &[u8]| match view.branch(branch) {
        None => true,
        Some(tip) => Some(tip) == parent,
    };
    match attached {
        SyncPointBranch::Detached => None,
        SyncPointBranch::Attached {
            name,
            fallback_to_main,
        } => {
            if name == b"main" {
                follows(b"main").then(|| b"main".to_vec())
            } else if view.branch(name) == parent {
                Some(name.clone())
            } else if *fallback_to_main && follows(b"main") {
                Some(b"main".to_vec())
            } else {
                None
            }
        }
        SyncPointBranch::DefaultMain => follows(b"main").then(|| b"main".to_vec()),
    }
}

/// Low-level `op_type::SAVE` commit recorder matching `pqvcs_cli_engine::commands::save::record_save_commit`.
pub fn record_save_commit(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    view: &View,
    base_revision: &ObjectId,
    current: &Change,
    description: &[u8],
) -> Result<ObjectId, CliError> {
    let now = SystemClock.now();
    let attached = attached_sync_point_branch(repo, idx)?;
    let (described, next, next_view) = repo.with_store_batch(|store| {
        let described_change = Change {
            id: current.id,
            parents: current.parents.clone(),
            predecessors: vec![base_revision.clone()],
            tree: current.tree.clone(),
            description: description.to_vec(),
            time: now,
        };
        let described = store.put(&described_change.encode()?)?;
        let next_change = Change {
            id: ChangeId::random()?,
            parents: vec![described.clone()],
            predecessors: Vec::new(),
            tree: current.tree.clone(),
            description: Vec::new(),
            time: now,
        };
        let next = store.put(&next_change.encode()?)?;
        let mut branches = view.branches().to_vec();
        if let Some(branch) = branch_to_move(view, described_change.parents.first(), &attached) {
            branches.retain(|(name, _)| name.as_slice() != branch.as_slice());
            branches.push((branch, described.clone()));
        }
        let next_view = View::new_with_workspaces(
            view.working_copy.clone(),
            branches,
            view.tags().to_vec(),
            view.workspaces().to_vec(),
        )?
        .with_workspace_revision(repo.workspace_name().as_bytes(), next.clone())?;
        store.put(&next_view.encode()?)?;
        Ok((described, next, next_view))
    })?;
    ops::record(
        repo,
        idx,
        signer,
        op_type::SAVE,
        &next_view,
        &[described, next],
        None,
    )
}

fn verify_tree_objects(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    seen: &mut HashSet<ObjectId>,
) -> Result<(), String> {
    if !seen.insert(tree_id.clone()) {
        return Ok(());
    }
    let bytes = store
        .get(tree_id)
        .map_err(|e| format!("missing tree {tree_id}: {e}"))?;
    let tree = Tree::decode(&bytes).map_err(|e| format!("corrupt tree {tree_id}: {e}"))?;
    for entry in tree.entries() {
        match entry.kind {
            EntryKind::Directory => verify_tree_objects(store, &entry.target, seen)?,
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink => {
                if seen.insert(entry.target.clone()) {
                    pqvcs_kernel::chunk::read_file(store, &entry.target)
                        .map_err(|e| format!("corrupt file object {}: {e}", entry.target))?;
                }
            }
            EntryKind::Conflict | EntryKind::Submodule => {}
        }
    }
    Ok(())
}

/// Verifies operation log integrity, view chain, and reachable objects
/// in-process using only `pqvcs-cli-core` and `pqvcs-kernel`.
pub fn verify_repo_in_process(ord: &OrdHarness, context: &str) {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, report) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(
        report.unrecovered_tail_bytes, 0,
        "{context}: unexpected unrecovered operation log tail"
    );
    let store = repo.store();
    let mut seen_objects = HashSet::new();
    let mut expected_prev: Option<ObjectId> = None;
    let mut revisions_by_id: HashMap<ObjectId, Change> = HashMap::new();
    for op in idx.ops() {
        assert_eq!(
            op.input_view.as_ref(),
            expected_prev.as_ref(),
            "{context}: broken view chain at op {:?}",
            op.op_type
        );
        let view_bytes = store
            .get(&op.output_view)
            .unwrap_or_else(|e| panic!("{context}: missing view {}: {e}", op.output_view));
        let view = View::decode(&view_bytes)
            .unwrap_or_else(|e| panic!("{context}: corrupt view {}: {e}", op.output_view));
        expected_prev = Some(op.output_view.clone());

        let mut rev_ids = op.created.clone();
        rev_ids.push(view.working_copy.clone());
        rev_ids.extend(view.branches().iter().map(|(_, id)| id.clone()));
        for rev_id in rev_ids {
            if let std::collections::hash_map::Entry::Vacant(slot) = revisions_by_id.entry(rev_id) {
                let bytes = store
                    .get(slot.key())
                    .unwrap_or_else(|e| panic!("{context}: missing change {}: {e}", slot.key()));
                let change = Change::decode(&bytes)
                    .unwrap_or_else(|e| panic!("{context}: corrupt change {}: {e}", slot.key()));
                verify_tree_objects(store, &change.tree, &mut seen_objects)
                    .unwrap_or_else(|e| panic!("{context}: {e}"));
                slot.insert(change);
            }
        }
    }
}
