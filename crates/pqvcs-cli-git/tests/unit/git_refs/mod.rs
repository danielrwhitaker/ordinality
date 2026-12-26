use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{GitConfig, RefStorage};
use pqvcs_cli_git::git::mapping::Mapping;
use pqvcs_cli_git::git::refs::barriers::file_sync_log;
use pqvcs_cli_git::git::refs::head::read_head_fallback;
use pqvcs_cli_git::git::refs::txn::{head_link_matches, moved_error, transaction_input};
use pqvcs_kernel::git::{GitId, HeadState};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
#[cfg(unix)]
use std::path::Path;

use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::git::ObjectFormat;

use pqvcs_cli_git::git::config::{AutoCrlf, Eol};
#[cfg(unix)]
use pqvcs_cli_git::git::refs::SYMREF_TXN_VERSION;
use pqvcs_cli_git::git::refs::{
    expected_absence_holds, files_ref_present, head_ref_exists, packed_refs, parse_for_each_ref,
    parse_git_id, parse_head_file, parse_symbolic_ref, read_files_head_link, read_files_state,
    read_files_state_with_limits, read_files_state_with_mapping, read_head_and_commit,
    read_head_link, read_state, read_state_fallback, transaction, valid_ref_name, FastRead,
    GitState, HeadLink, HeadUpdate, LooseRefBudget, RefError, RefUpdate, MAX_LOOSE_REF_DEPTH,
    MAX_PACKED_REFS_BYTES, MAX_REF_FILE_BYTES,
};

struct Scratch {
    root: PathBuf,
    home: PathBuf,
    work: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Scratch {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = pqvcs_cli_core::test_tmp::temp_root()
            .join(format!("ord-refs-{name}-{}-{stamp}", std::process::id()));
        let home = root.join("home");
        let work = root.join("work");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&work).unwrap();
        Scratch { root, home, work }
    }

    fn git_dir(&self) -> PathBuf {
        self.work.join(".git")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn isolate(command: &mut Command, scratch: &Scratch) {
    command
        .env("HOME", &scratch.home)
        .env("USERPROFILE", &scratch.home)
        .env("XDG_CONFIG_HOME", scratch.home.join(".config"))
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
    ] {
        command.env_remove(variable);
    }
}

fn run_git(scratch: &Scratch, args: &[&str]) -> Output {
    let mut command = Command::new("git");
    command.current_dir(&scratch.work).args(args);
    isolate(&mut command, scratch);
    command.output().unwrap()
}

fn run_git_stdin(scratch: &Scratch, args: &[&str], input: &[u8]) -> Output {
    let mut command = Command::new("git");
    command.current_dir(&scratch.work).args(args);
    command.stdin(Stdio::piped());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    isolate(&mut command, scratch);
    let mut child = command.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn git_ok(scratch: &Scratch, args: &[&str]) -> Output {
    let out = run_git(scratch, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out
}

fn init_repo(name: &str, extra_init_args: &[&str]) -> Scratch {
    let scratch = Scratch::new(name);
    let mut args = vec!["init", "--quiet", "--template=", "-b", "main"];
    args.extend_from_slice(extra_init_args);
    git_ok(&scratch, &args);
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
    scratch
}

fn init_scratch(name: &str) -> Scratch {
    init_repo(name, &[])
}

fn output_text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone())
        .unwrap()
        .trim()
        .to_owned()
}

fn head_hex(scratch: &Scratch) -> String {
    output_text(&git_ok(scratch, &["rev-parse", "HEAD"]))
}

fn id_from_hex(text: &str) -> GitId {
    let bytes = hex::decode(text).unwrap();
    let format = match bytes.len() {
        20 => ObjectFormat::Sha1,
        32 => ObjectFormat::Sha256,
        len => panic!("unexpected Git ID length {len}"),
    };
    GitId::new(format, &bytes).unwrap()
}

fn commit_file(scratch: &Scratch, name: &str, content: &str) -> GitId {
    fs::write(scratch.work.join(name), content).unwrap();
    git_ok(scratch, &["add", name]);
    git_ok(scratch, &["commit", "-qm", content]);
    id_from_hex(&head_hex(scratch))
}

fn test_config(format: ObjectFormat, ref_storage: RefStorage) -> GitConfig {
    GitConfig {
        autocrlf: AutoCrlf::False,
        eol: Eol::Native,
        symlinks: true,
        ignorecase: false,
        name: None,
        email: None,
        editor: None,
        excludes_file: None,
        attributes_file: None,
        object_format: format,
        ref_storage,
        sparse_checkout: false,
        worktree: None,
        bare: false,
        hooks_path: None,
        has_branch_upstream: false,
        lfs_storage: None,
        filters: std::collections::BTreeMap::new(),
        filter_required: std::collections::BTreeSet::new(),
        non_deterministic_filters: std::collections::BTreeSet::new(),
    }
}

fn fixed_id(fill: u8) -> GitId {
    GitId::new(ObjectFormat::Sha1, &[fill; 20]).unwrap()
}

fn ref_get<'a>(refs: &'a BTreeMap<Vec<u8>, GitId>, name: &[u8]) -> Option<&'a GitId> {
    refs.get(name)
}

fn files_state(scratch: &Scratch) -> GitState {
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    match read_files_state(&scratch.git_dir(), cfg.object_format, false).unwrap() {
        FastRead::State(state) => state,
        FastRead::Fallback => panic!("files backend needed the fallback"),
    }
}

fn escape_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| match b {
            b' '..=b'~' => char::from(*b).to_string(),
            _ => format!("\\x{b:02x}"),
        })
        .collect()
}

fn find_git(scratch: &Scratch) -> Option<Git> {
    match Git::find(&scratch.work) {
        Ok(git) => Some(git),
        Err(unavailable) => {
            eprintln!(
                "skipping Git-dependent refs test until git binary support is available: {}",
                unavailable.0
            );
            None
        }
    }
}

fn rev_parse(scratch: &Scratch, name: &str) -> String {
    output_text(&git_ok(scratch, &["rev-parse", name]))
}

fn ref_exists(scratch: &Scratch, name: &str) -> bool {
    run_git(scratch, &["show-ref", "--verify", "--quiet", name])
        .status
        .success()
}

fn git_version_at_least(major: u32, minor: u32) -> bool {
    // Not a Scratch: callers may already hold one, and each Scratch holds the env lock.
    let out = Command::new("git").arg("version").output().unwrap();
    assert!(out.status.success(), "git version failed: {out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    let version = text.strip_prefix("git version ").unwrap();
    let mut parts = version.split('.');
    let actual_major = parts.next().unwrap().parse::<u32>().unwrap();
    let actual_minor = parts.next().unwrap().parse::<u32>().unwrap();
    (actual_major, actual_minor) >= (major, minor)
}

fn tag_symbolic_release(scratch: &Scratch, target: &str) {
    git_ok(scratch, &["tag", "published", target]);
    git_ok(
        scratch,
        &["symbolic-ref", "refs/heads/release", "refs/tags/published"],
    );
}

fn loose_ref_text(scratch: &Scratch, name: &str) -> Option<String> {
    fs::read_to_string(scratch.git_dir().join(name)).ok()
}

fn dangle_release(scratch: &Scratch, target: &str) {
    tag_symbolic_release(scratch, target);
    git_ok(scratch, &["tag", "-d", "published"]);
    let listed = output_text(&git_ok(
        scratch,
        &["for-each-ref", "--format=%(refname)", "refs/heads"],
    ));
    assert!(
        !listed.contains("refs/heads/release"),
        "for-each-ref lists the dangling alias: {listed}"
    );
}

#[cfg(unix)]
fn make_fifo(path: &Path) {
    let status = Command::new("mkfifo").arg(path).status().unwrap();
    assert!(status.success(), "mkfifo failed for {}", path.display());
}

fn assert_unmanaged_symbolic_head_resolution(name: &str, init_args: &[&str], storage: RefStorage) {
    let scratch = init_repo(name, init_args);
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    git_ok(
        &scratch,
        &[
            "update-ref",
            "refs/custom/feature",
            &hex::encode(second.bytes()),
        ],
    );
    git_ok(
        &scratch,
        &["update-ref", "refs/heads/main", &hex::encode(first.bytes())],
    );
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/custom/feature"]);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, storage);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        state.head,
        HeadState::Attached(b"refs/custom/feature".to_vec())
    );
    assert_eq!(state.head_commit(), Some(&second));
    assert!(!state.refs.contains_key(b"refs/custom/feature".as_slice()));
    let (head_only, head_commit_only) =
        read_head_and_commit(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        head_only,
        HeadState::Attached(b"refs/custom/feature".to_vec())
    );
    assert_eq!(head_commit_only, Some(second));

    // Dangling unmanaged symbolic ref must report Unborn, never Attached without a commit.
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/custom/missing"]);
    let dangling = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        dangling.head,
        HeadState::Unborn(b"refs/custom/missing".to_vec())
    );
    assert_eq!(dangling.head_commit(), None);
    let (dangling_head, dangling_commit) =
        read_head_and_commit(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        dangling_head,
        HeadState::Unborn(b"refs/custom/missing".to_vec())
    );
    assert_eq!(dangling_commit, None);
}

mod files_txn_tests;
mod loose_tag_tests;
mod part_1;
mod part_2;
mod part_3;
mod worktree_tests;
