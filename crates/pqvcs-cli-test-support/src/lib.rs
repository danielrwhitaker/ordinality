//! `pqvcs-cli-test-support`: dev-only shared helpers for `pqvcs-cli`
//! integration tests.
//!
//! - [`TestDir`]: a temporary directory made by hand, as in
//!   `crates/pqvcs-kernel/tests/test_dir.rs` (no `tempfile` crate is pinned).
//! - [`OrdHarness`]: runs the `ord` binary with an isolated environment, so no test
//!   reads or writes the real user's keys (design.md, "Testing Strategy").

#![forbid(unsafe_code)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-cli-test-support is dev-only and must never be compiled into a release build"
);

pub mod fixture;
mod fixture_built;
pub mod git;
pub mod git_in_process;
pub mod lib_fixture;
pub mod m9_support;
pub mod reference;
pub mod rng;

#[allow(unused_imports)]
pub use rng::Rng;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

use pqvcs_cli::keys::{device_signer, publish_delegation, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan::snapshot_with;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

static COUNTER: AtomicU64 = AtomicU64::new(0);
static SHARED_KEYS: LazyLock<OrdHarness> = LazyLock::new(|| OrdHarness::key_holder("shared-keys"));

/// Returns a process-wide read-only [`OrdHarness`] key holder initialized once
/// per test binary, for tests that do not mutate or inspect device key
/// creation.
pub fn shared_keys() -> &'static OrdHarness {
    &SHARED_KEYS
}

/// A directory under the test temp root, unique to this process and call,
/// removed on drop.
pub struct TestDir(PathBuf);

#[allow(unused_imports)]
pub use pqvcs_cli::test_tmp::{disk_tmp_disabled, disk_tmp_requested};

impl TestDir {
    /// Creates a unique directory removed on drop. On Linux, places it under
    /// `/dev/shm` when `/dev/shm` exists and is writable unless
    /// `ORD_TEST_DISK_TMP` is set, falling back to [`std::env::temp_dir`].
    pub fn new(name: &str) -> Self {
        let root = pqvcs_cli::test_tmp::temp_root();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = root.join(format!("pqvcs-cli-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        if std::fs::create_dir_all(&p).is_ok() {
            return Self(p);
        }
        Self::new_on_disk(name)
    }

    /// Creates `<temp>/pqvcs-cli-<name>-<pid>-<n>` under
    /// [`std::env::temp_dir`], opting out of Linux `/dev/shm` tmpfs storage.
    pub fn new_on_disk(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = pqvcs_cli::test_tmp::executable_root()
            .join(format!("pqvcs-cli-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    /// Creates a directory for fixture files the test or its child processes
    /// execute. These use the traditional system temp root rather than
    /// `/dev/shm`, which Linux systems may mount `noexec`.
    pub fn new_executable(name: &str) -> Self {
        Self::new_on_disk(name)
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The `ord` binary Cargo built for this test run.
pub fn binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_ord")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_ord"))
        .map(PathBuf::from)
        .expect("NEXTEST_BIN_EXE_ord or CARGO_BIN_EXE_ord must be set by Cargo or nextest")
}

/// Runs `ord` in an isolated environment inside one [`TestDir`], on every
/// platform:
///
/// - `PQVCS_KEY_DIR` set to `<dir>/device-keys`, so device keys are only ever
///   created there;
/// - `PQVCS_SIGN_KEY_DIR` set to `<dir>/sign-keys`, so the Signing_Tool's
///   key directory is never the real one either;
/// - `ORD_AGENT_RUN` and `ORD_AGENT_KEY` removed, so a test never runs as an
///   agent by accident (for example when the tests themselves run under
///   `ord agent`);
/// - the working directory set to `<dir>/work`, an empty directory.
pub struct OrdHarness {
    dir: TestDir,
    /// Another environment whose device and signing key directories this one
    /// uses instead of its own ([`OrdHarness::sharing_keys`]).
    keys: Option<(PathBuf, PathBuf)>,
}

impl OrdHarness {
    /// A fresh isolated environment.
    pub fn new(name: &str) -> Self {
        Self::with_dir(TestDir::new(name))
    }

    /// A fresh isolated environment for a test whose child processes execute
    /// fixture files from it.
    pub fn new_executable(name: &str) -> Self {
        Self::with_dir(TestDir::new_executable(name))
    }

    fn with_dir(dir: TestDir) -> Self {
        for sub in ["device-keys", "sign-keys", "work"] {
            let path = dir.path().join(sub);
            std::fs::create_dir_all(&path).unwrap();
            #[cfg(unix)]
            if sub != "work" {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        Self { dir, keys: None }
    }

    fn with_shared_keys(dir: TestDir, keys: (PathBuf, PathBuf)) -> Self {
        std::fs::create_dir_all(dir.path().join("work")).unwrap();
        Self {
            dir,
            keys: Some(keys),
        }
    }

    /// A fresh environment with a Device_Key already created in it, for
    /// property tests to share through [`OrdHarness::sharing_keys`]. Creating the key
    /// once, before any case runs, means parallel cases never race to create
    /// it and no case pays for a key of its own.
    pub fn key_holder(name: &str) -> Self {
        let holder = Self::new(name);
        key_store(&holder)
            .load_or_create(
                pqvcs_keystore::device_entry_name(
                    pqvcs_kernel::crypto::default_composite_algorithm(),
                ),
                Profile::Default,
            )
            .expect("create shared device key");
        holder
    }

    /// A fresh environment that uses `holder`'s key directories. Everything
    /// else (the working directory, the Repository) is its own.
    pub fn sharing_keys(name: &str, holder: &OrdHarness) -> Self {
        Self::with_shared_keys(
            TestDir::new(name),
            (holder.key_dir(), holder.sign_key_dir()),
        )
    }

    /// A fresh environment sharing the process-wide read-only key directories
    /// from [`shared_keys`].
    pub fn shared(name: &str) -> Self {
        Self::sharing_keys(name, shared_keys())
    }

    /// The directory everything happens in.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// The working directory commands run in.
    pub fn work(&self) -> PathBuf {
        self.dir().join("work")
    }

    /// `PQVCS_KEY_DIR` for `ord`.
    pub fn key_dir(&self) -> PathBuf {
        match &self.keys {
            Some((device, _)) => device.clone(),
            None => self.dir().join("device-keys"),
        }
    }

    /// `PQVCS_SIGN_KEY_DIR` for `ord`.
    pub fn sign_key_dir(&self) -> PathBuf {
        match &self.keys {
            Some((_, sign)) => sign.clone(),
            None => self.dir().join("sign-keys"),
        }
    }

    /// A command for the binary with the isolated environment and `args`,
    /// run in `cwd`. Callers may add or remove more variables before running it.
    pub fn command_in<I, S>(&self, cwd: &Path, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new(binary());
        cmd.args(args)
            .current_dir(cwd)
            .env("PQVCS_KEY_DIR", self.key_dir())
            .env("PQVCS_SIGN_KEY_DIR", self.sign_key_dir())
            .env("ORD_CONFIG_HOME", self.dir().join("config-home"))
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY");
        cmd
    }

    /// [`command_in`](Self::command_in) the working directory.
    pub fn command<I, S>(&self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command_in(&self.work(), args)
    }

    /// Runs `ord` with `args` in the working directory and returns its output
    /// (standard input is empty).
    pub fn run<I, S>(&self, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command(args).output().unwrap()
    }

    /// Runs `ord` in-process in `cwd` with the harness's isolated thread-local
    /// environment (`PQVCS_KEY_DIR`, `PQVCS_SIGN_KEY_DIR`, `ORD_CONFIG_HOME`,
    /// removing `ORD_AGENT_RUN` and `ORD_AGENT_KEY`), without mutating the
    /// process working directory or process-wide environment.
    #[allow(dead_code)]
    pub fn run_in_process_in<I, S>(&self, cwd: &Path, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.run_in_process_with_env(cwd, args, &[])
    }

    /// Runs `ord` in-process in the harness's working directory with isolated
    /// thread-local environment and captured stdout/stderr.
    #[allow(dead_code)]
    pub fn run_in_process<I, S>(&self, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.run_in_process_in(&self.work(), args)
    }

    /// Runs `ord` in-process in `cwd` with the harness's isolated thread-local
    /// environment plus per-call `(key, Some(val) | None)` overrides.
    #[allow(dead_code)]
    pub fn run_in_process_with_env<I, S>(
        &self,
        cwd: &Path,
        args: I,
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut guard = pqvcs_cli::test_env::EnvGuard::new();
        guard.remove("ORD_KEY_DIR");
        guard.set("PQVCS_KEY_DIR", self.key_dir());
        guard.set("PQVCS_SIGN_KEY_DIR", self.sign_key_dir());
        guard.set("ORD_CONFIG_HOME", self.dir().join("config-home"));
        guard.remove("ORD_AGENT_RUN");
        guard.remove("ORD_AGENT_KEY");
        for (name, value) in extra_env {
            match value {
                Some(v) => guard.set(name, v),
                None => guard.remove(name),
            }
        }
        let result = pqvcs_cli::run_in_process(cwd, args);
        drop(guard);
        in_process_to_output(result)
    }
}

#[allow(dead_code)]
fn in_process_to_output(result: pqvcs_cli::InProcessOutput) -> Output {
    #[cfg(unix)]
    let status = {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw((result.exit_code & 0xff) << 8)
    };
    #[cfg(windows)]
    let status = {
        use std::os::windows::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(result.exit_code as u32)
    };
    Output {
        status,
        stdout: result.stdout,
        stderr: result.stderr,
    }
}

/// Asserts that `output` succeeded for `program` with `args` and returns its
/// stdout bytes.
pub fn checked<S: std::fmt::Debug>(output: Output, program: &str, args: &[S]) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{program} {args:?}: {:?}; stdout: {}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output.stdout
}

/// Asserts that `output` succeeded for `args` and returns its stdout bytes.
pub fn checked_args<S: std::fmt::Debug>(output: Output, args: &[S]) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{args:?} failed: {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output.stdout
}

/// Asserts that `output` succeeded for `action` and returns its stdout bytes.
pub fn checked_action(output: Output, action: &str) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{action}: status {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// Asserts that `output` succeeded for `action`.
pub fn assert_checked_action(output: &Output, action: &str) {
    assert!(
        output.status.success(),
        "{action}: status {:?}, stderr {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Asserts that `out` exited with code 0 and returns `out`.
pub fn ok_output(out: Output) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// Asserts that `out` exited with code 0 for `command`, reporting stdout and stderr on failure.
pub fn run_ok(out: Output, command: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{command} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Lossily decodes `out.stdout` into an owned `String`.
#[allow(dead_code)]
pub fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Lossily decodes `out.stderr` into an owned `String`.
#[allow(dead_code)]
pub fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Lossily decodes `bytes` into an owned `String`.
#[allow(dead_code)]
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Decodes UTF-8 `bytes` and trims leading and trailing whitespace.
#[allow(dead_code)]
pub fn trimmed_text(bytes: &[u8]) -> String {
    std::str::from_utf8(bytes).unwrap().trim().to_owned()
}

/// Loads and decodes a canonical object `T` from `repo`'s store.
#[allow(dead_code)]
pub fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

/// Loads and decodes a [`View`] from `repo`'s store.
#[allow(dead_code)]
pub fn load_view(repo: &Repo, id: &ObjectId) -> View {
    load(repo, id)
}

/// Loads and decodes a [`Change`] from `repo`'s store.
#[allow(dead_code)]
pub fn load_change(repo: &Repo, id: &ObjectId) -> Change {
    load(repo, id)
}

/// Loads and decodes the current [`View`] from `idx`.
#[allow(dead_code)]
pub fn current_view(repo: &Repo, idx: &OpIndex) -> View {
    load_view(repo, idx.current_view().unwrap())
}

/// Reads `ord.work().join(name)` as raw bytes.
#[allow(dead_code)]
pub fn read_work(ord: &OrdHarness, name: &str) -> Vec<u8> {
    std::fs::read(ord.work().join(name)).unwrap()
}

/// Returns the sequence of `op_type` values recorded in `ord`'s Operation_Log.
#[allow(dead_code)]
pub fn op_types(ord: &OrdHarness) -> Vec<u64> {
    inspect_read_only(ord, |_, idx| {
        idx.ops().iter().map(|op| op.op_type).collect()
    })
}

/// Builds an [`Signer::Agent`] signed by `device` using a caller-supplied
/// `key`, `run`, and `workload`. When `publish` is `true`, publishes the
/// delegation to `repo` via [`publish_delegation`]; when `false`, leaves the
/// repository untouched.
#[allow(dead_code)]
pub fn agent_signer_with_key(
    repo: &Repo,
    device: &Signer,
    key: KeyPair,
    run: [u8; 16],
    workload: &[u8],
    publish: bool,
) -> Signer {
    let Signer::Device(device_key) = device else {
        panic!("expected device signer");
    };
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: key.public().clone(),
        workload: workload.to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(3_600_000),
    };
    let delegation = SignedRecord::sign(&delegation, device_key, repo.config().profile).unwrap();
    if publish {
        publish_delegation(repo, &run, &delegation, device_key.public()).unwrap();
    }
    let delegation_id = delegation.entry_id(repo.config().hash);
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

/// Generates a fresh agent key and builds an [`Signer::Agent`] signed by
/// `device` with explicit `workload` and `publish` parameters.
#[allow(dead_code)]
pub fn agent_signer(
    repo: &Repo,
    device: &Signer,
    run: [u8; 16],
    workload: &[u8],
    publish: bool,
) -> Signer {
    let key = KeyPair::generate(repo.config().profile).unwrap();
    agent_signer_with_key(repo, device, key, run, workload, publish)
}

/// Opens the isolated file [`KeyStore`] for `ord`, ensuring Unix `0o700` permissions.
pub fn key_store(ord: &OrdHarness) -> KeyStore {
    let dir = ord.key_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    KeyStore::file(dir)
}

fn init_repo_inner(ord: &OrdHarness, take_snapshot: bool) {
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(ord);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree,
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode().unwrap()).unwrap();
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
    if take_snapshot {
        snapshot_with(&repo, &mut idx, &signer, &[]).unwrap();
    }
    drop(idx);
    drop(repo);
}

/// Initializes a repository in `ord.work()` and records its `INIT` Operation.
pub fn init_repo(ord: &OrdHarness) {
    init_repo_inner(ord, false);
}

/// Initializes a repository in `ord.work()`, records its `INIT` Operation, and
/// takes an initial snapshot.
pub fn init_repo_with_snapshot(ord: &OrdHarness) {
    init_repo_inner(ord, true);
}

/// Opens the repository under a write lock with its [`OpIndex`] and device
/// [`Signer`], passing all three to `f`.
pub fn with_write_repo<T>(
    ord: &OrdHarness,
    f: impl FnOnce(&Repo, &mut OpIndex, &Signer) -> T,
) -> T {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(ord);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    f(&repo, &mut idx, &signer)
}

/// Writes `bytes` to `ord.work().join(name)`, creating any missing parent directories.
pub fn write_work(ord: &OrdHarness, name: &str, bytes: &[u8]) {
    let path = ord.work().join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
}

/// Toggles `case_insensitive` in `ord.work()/.ord/config`.
pub fn set_case_insensitive(ord: &OrdHarness, ci: bool) {
    let path = ord.work().join(".ord/config");
    let text = std::fs::read_to_string(&path).unwrap();
    let updated = if ci {
        text.replace("case_insensitive = false", "case_insensitive = true")
    } else {
        text.replace("case_insensitive = true", "case_insensitive = false")
    };
    std::fs::write(path, updated).unwrap();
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

/// Opens the repository and its [`OpIndex`] (with normal recovery) under a read
/// lock and passes both to `f`.
pub fn inspect<T>(ord: &OrdHarness, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    f(&repo, &idx)
}

/// Opens the repository and its [`OpIndex`] in read-only mode under a read lock
/// and passes both to `f`.
pub fn inspect_read_only<T>(ord: &OrdHarness, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    f(&repo, &idx)
}

/// Opens the repository and its [`OpIndex`] in read-only mode under a read
/// lock, asserting there are no unrecovered tail bytes, and passes both to `f`.
pub fn inspect_read_only_clean<T>(ord: &OrdHarness, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, report) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(report.unrecovered_tail_bytes, 0);
    f(&repo, &idx)
}

/// A property test's case count: `default`, or `PROPTEST_CASES` when that is
/// a smaller positive number, so a quick loop (`check.ps1 -Quick`) runs fewer
/// cases. CI and checkpoint runs leave it unset and run the full count.
pub fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .filter(|&count| count > 0)
        .map_or(default, |count| count.min(default))
}

/// Partitions sequential `0..total` case indices into `shards` disjoint
/// deterministic shards without dropping or duplicating any index.
pub fn shard_indices(total: u32, shard: usize, shards: usize) -> Vec<u64> {
    shard_indices_with_offset(total, shard, shards, 0)
}

/// Like [`shard_indices`], but rotates the remainder start index by `offset`
/// (modulo `shards`) so modules with `total % shards != 0` can stagger which
/// shards receive the extra case without dropping or duplicating any index.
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

/// Canonical remainder-rotation schedule for all 22 8-way sharded property
/// modules in `crates/pqvcs-cli/tests/integration/*.rs`.
///
/// Each entry is `(module_name, default_cases, offset, uses_contiguous_range)`.
/// Complementary offsets (`o` and `(o + 4) % 8`) ensure that when
/// `default_cases % 8 == 4` (100 cases across 8 shards), remainder cases are
/// distributed evenly across shards 0..7 rather than stacking on shards 0..3.
pub const SHARDED_PROPERTY_SCHEDULE: &[(&str, u32, usize, bool)] = &[
    // Priority-100 Git subprocess-heavy modules (every shard gets 2 remainders)
    ("prop_git_export", 100, 0, false),
    ("prop_git_import", 100, 4, false),
    ("prop_git_no_panic", 100, 2, true),
    ("prop_git_smudge", 100, 6, false),
    // Remaining cli_integration Git subprocess-heavy modules
    ("prop_git_index", 100, 2, false),
    ("prop_git_agent", 100, 6, false),
    ("prop_git_clean", 100, 0, false),
    ("prop_git_drift", 100, 4, false),
    ("prop_git_ignore", 100, 1, false),
    ("prop_git_objects", 100, 5, false),
    ("prop_git_undo", 100, 3, false),
    ("prop_git_verify", 100, 7, false),
    ("prop_git_wc", 100, 1, false),
    // backend_integration + cli_integration ord property modules
    ("backend_prop_no_panic", 100, 5, true),
    ("prop_roundtrip", 100, 0, false),
    ("prop_unmaterialized", 100, 4, false),
    ("prop_undo", 100, 2, false),
    ("prop_undo_run", 100, 6, false),
    ("prop_verify", 100, 3, false),
    ("prop_no_escape", 256, 7, false),
    // fault_integration modules (paired 0/4)
    ("backend_prop_git_crash", 100, 0, false),
    ("prop_checkout_safety", 100, 4, false),
];

/// Returns the configured remainder-rotation offset for a sharded property
/// module listed in [`SHARDED_PROPERTY_SCHEDULE`].
pub fn shard_offset(module: &str) -> usize {
    SHARDED_PROPERTY_SCHEDULE
        .iter()
        .find(|&&(name, _, _, _)| name == module)
        .map(|&(_, _, offset, _)| offset)
        .unwrap_or_else(|| panic!("unknown sharded property module: {module}"))
}

/// Partitions sequential `0..total` case indices into `shards` disjoint
/// contiguous balanced ranges without dropping or duplicating any index.
///
/// Unlike strided [`shard_indices`], contiguous ranges preserve consecutive
/// seed residues (`seed % 8`, `seed % 2`, etc.) within every shard so each
/// shard exercises every mutation mode.
pub fn shard_range(total: u32, shard: usize, shards: usize) -> std::ops::Range<u64> {
    shard_range_with_offset(total, shard, shards, 0)
}

/// Like [`shard_range`], but rotates the remainder start shard by `offset`
/// (modulo `shards`) so contiguous-range modules with `total % shards != 0`
/// can stagger which shards receive the extra case while keeping contiguous
/// seed residues (`seed % 8`, `seed % 2`, etc.) inside every shard.
pub fn shard_range_with_offset(
    total: u32,
    shard: usize,
    shards: usize,
    offset: usize,
) -> std::ops::Range<u64> {
    assert!(shards > 0, "shard count must be positive");
    assert!(
        shard < shards,
        "shard index {shard} out of range for {shards} shards"
    );
    let rotated = (shard + shards - (offset % shards)) % shards;
    let total = u64::from(total);
    let shards = u64::try_from(shards).expect("shard count fits in u64");
    let rotated = u64::try_from(rotated).expect("shard index fits in u64");
    let base = total / shards;
    let remainder = total % shards;
    let start = rotated * base + rotated.min(remainder);
    let len = base + u64::from(rotated < remainder);
    start..(start + len)
}

/// Returns the number of cases assigned to `shard` out of `shards` total
/// shards for a property whose default case count is `default_cases`.
#[allow(dead_code)]
pub fn shard_case_count(default_cases: u32, shard: usize, shards: usize, offset: usize) -> u32 {
    u32::try_from(shard_indices_with_offset(cases(default_cases), shard, shards, offset).len())
        .expect("shard case count fits in u32")
}

pub fn workers_from(
    override_var: Option<&OsStr>,
    nextest_var: Option<&OsStr>,
    available_parallelism: Option<std::num::NonZeroUsize>,
) -> usize {
    if let Some(override_count) = override_var
        .and_then(|raw| raw.to_str())
        .and_then(|text| text.trim().parse::<usize>().ok())
        .filter(|&count| count > 0)
    {
        return override_count;
    }
    if nextest_var.is_some_and(|value| !value.is_empty()) {
        return 1;
    }
    available_parallelism.map_or(4, |n| n.get().min(8))
}

/// Threads [`run_parallel`] and property test worker pools use:
/// `ORD_TEST_WORKERS` when set (e.g. `2` under `[profile.ci-fault]` matching
/// `threads-required = 2`, or a caller override), else 1 under `cargo-nextest`
/// (matching `threads-required = 1` in `[profile.default]` and `[profile.ci]`
/// so nextest schedules one shard per CPU slot without internal thread
/// oversubscription), else the machine's parallelism capped at 8.
pub fn workers() -> usize {
    workers_from(
        std::env::var_os("ORD_TEST_WORKERS").as_deref(),
        std::env::var_os("NEXTEST").as_deref(),
        std::thread::available_parallelism().ok(),
    )
}

/// The text of a caught panic.
pub fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_string())
}

/// Runs `run` on every item on [`workers`] threads. A failure or panic is
/// reported as `label(item): message`. After the first one no new item starts,
/// and that first report is returned.
pub fn run_parallel<T, L, F>(items: &[T], label: L, run: F) -> Result<(), String>
where
    T: Sync,
    L: Fn(&T) -> String + Sync,
    F: Fn(&T) -> Result<(), String> + Sync,
{
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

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

/// `count` deterministic seeds generated from `rng_seed`, one per case.
/// `ORD_TEST_SEEDS` (comma-separated) replays chosen seeds instead, such as
/// the one a failure reported. Each shard of a property passes a different
/// fixed seed, so the shards are reproducible and cover distinct case streams.
fn fixed_seeds(count: u32, rng_seed: u64) -> Vec<u64> {
    use proptest::arbitrary::any;
    use proptest::strategy::Strategy;
    use proptest::test_runner::{Config, RngSeed, TestRunner};

    if let Ok(text) = std::env::var("ORD_TEST_SEEDS") {
        let seeds: Vec<u64> = text
            .split(',')
            .filter(|seed| !seed.trim().is_empty())
            .map(|seed| {
                seed.trim()
                    .parse()
                    .expect("ORD_TEST_SEEDS holds comma-separated u64 seeds")
            })
            .collect();
        assert!(!seeds.is_empty(), "ORD_TEST_SEEDS is empty");
        return seeds;
    }
    let mut config = Config::with_cases(count);
    config.rng_seed = RngSeed::Fixed(rng_seed);
    config.failure_persistence = None;
    let seeds = std::sync::Mutex::new(Vec::new());
    TestRunner::new(config)
        .run(&any::<u64>().no_shrink(), |seed| {
            seeds.lock().unwrap().push(seed);
            Ok(())
        })
        .unwrap();
    seeds.into_inner().unwrap()
}

/// The one case `strategy` generates from `seed`.
fn case_from_seed<S: proptest::strategy::Strategy>(strategy: &S, seed: u64) -> S::Value {
    use proptest::test_runner::{Config, RngSeed, TestRunner};

    let mut config = Config::with_cases(1);
    config.rng_seed = RngSeed::Fixed(seed);
    config.failure_persistence = None;
    let generated = std::sync::Mutex::new(None);
    TestRunner::new(config)
        .run(strategy, |case| {
            *generated.lock().unwrap() = Some(case);
            Ok(())
        })
        .unwrap();
    generated.into_inner().unwrap().expect("one seeded case")
}

/// Runs one deterministic shard of a property over `count` seeded cases from
/// `rng_seed` on [`workers`] threads. `count` is the shard's case count
/// (normally the property's count divided by its shard count), and `rng_seed`
/// is the shard's fixed stream seed. Each case is generated inside its worker
/// from `strategy()`, so the strategy itself need not be shared between
/// threads. A failure names the seed and the case; `ORD_TEST_SEEDS=<seed>`
/// replays it. Cases are not shrunk.
pub fn run_property_shard<S, M, F>(
    count: u32,
    rng_seed: u64,
    strategy: M,
    run: F,
) -> Result<(), String>
where
    S: proptest::strategy::Strategy,
    M: Fn() -> S + Sync,
    F: Fn(&S::Value) -> Result<(), proptest::test_runner::TestCaseError> + Sync,
{
    let seeds = fixed_seeds(count, rng_seed);
    run_parallel(
        &seeds,
        |seed| format!("seed {seed} (replay with ORD_TEST_SEEDS={seed})"),
        |&seed| {
            let case = case_from_seed(&strategy(), seed);
            run(&case).map_err(|error| format!("{error}\ncase: {case:#?}"))
        },
    )
}

/// Installs thread-local environment isolation for non-Git in-process `ord`
/// commands so host user config and global ignore files cannot leak into tests.
#[allow(dead_code)]
pub(crate) fn isolate_ord_env(ord: &OrdHarness) -> pqvcs_cli::test_env::EnvGuard {
    let mut env = pqvcs_cli::test_env::EnvGuard::new();
    env.set("HOME", ord.dir());
    env.set("USERPROFILE", ord.dir());
    env.set("XDG_CONFIG_HOME", ord.dir().join(".config"));
    env.set("ORD_CONFIG_HOME", ord.dir().join("config-home"));
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    env
}

/// Builds an in-process [`pqvcs_cli::commands::RunContext`] for `ord` pointing
/// at `ord.work()` and `ord.key_dir()` with device-only signing.
#[allow(dead_code)]
pub(crate) fn run_context(ord: &OrdHarness) -> pqvcs_cli::commands::RunContext {
    pqvcs_cli::commands::RunContext::resolve_from(&ord.work(), &[], None)
        .unwrap()
        .with_key_store_dir(ord.key_dir())
        .without_agent_credentials()
}

/// Builds an in-process [`pqvcs_cli::commands::RunContext`] for `ord` whose
/// `child_dir()` is `Some(ord.work())`, matching `ord -C <work>` for `ord agent`.
#[allow(dead_code)]
pub(crate) fn run_context_with_child_dir(ord: &OrdHarness) -> pqvcs_cli::commands::RunContext {
    pqvcs_cli::commands::RunContext::resolve_from(&ord.work(), &[PathBuf::from(".")], None)
        .unwrap()
        .with_key_store_dir(ord.key_dir())
        .without_agent_credentials()
}

/// Builds an in-process [`pqvcs_cli::commands::RunContext`] for `ord` with
/// explicit agent credentials (`run` hex and `Secret_Key_Text`).
#[allow(dead_code)]
pub(crate) fn run_context_with_agent(
    ord: &OrdHarness,
    run: &str,
    key: &str,
) -> pqvcs_cli::commands::RunContext {
    pqvcs_cli::commands::RunContext::resolve_from(&ord.work(), &[], None)
        .unwrap()
        .with_key_store_dir(ord.key_dir())
        .with_agent_credentials(pqvcs_cli::keys::AgentCredentials::from_str_pair(run, key))
}
