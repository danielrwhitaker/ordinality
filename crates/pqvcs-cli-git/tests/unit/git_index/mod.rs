//! Tests for the Git index update: in-progress detection, the rescue
//! capture, the reset, skip-worktree marking and lock contention.
//!
//! Capture and marking tests inject short retry schedules. Reset tests
//! exercise a single attempt; the Bridge retries the whole reset cycle.

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::GitConfig;
use pqvcs_cli_git::git::index::lock::{
    is_index_temp_name, is_lock_contention, OwnedIndexLock, TempIndex, INDEX_LOCK_OWNER_MAGIC,
};
use pqvcs_kernel::git::GitId;
use std::time::Duration;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::hash::HashAlgorithm;

use pqvcs_cli_git::git::binary::test_support::{fake_git, isolate_git_env, EnvGuard};
use pqvcs_cli_git::git::config::{AutoCrlf, Eol, RefStorage};
use pqvcs_cli_git::git::index::{
    bridge_marked, cached_index_tree, capture_staged_with, empty_tree, in_progress, mark_with,
    parse_ls_files_t, read_marked, reset_to_head, reset_with, retry_pending_reset, snapshot_index,
    sparse_paths, state_path, write_last_index_state, write_marked, CaptureOutcome, MarkOutcome,
    PendingReset, ResetOutcome, ResetPlan, ResetTarget,
};

/// Retry waits of 1 ms keep the lock tests fast; the production schedule
/// is a default argument, so the tests exercise the same code paths with
/// an injected schedule.
const FAST: [u64; 5] = [1, 1, 1, 1, 1];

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
            .join(format!("ord-index-{name}-{}-{stamp}", std::process::id()));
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
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_DEFAULT_HASH",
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

fn git_ok(scratch: &Scratch, args: &[&str]) -> Output {
    let out = run_git(scratch, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out
}

fn init_scratch(name: &str) -> Option<Scratch> {
    let scratch = Scratch::new(name);
    let init = run_git(&scratch, &["init", "--quiet", "--template=", "-b", "main"]);
    if !init.status.success() {
        eprintln!("skipping Git-dependent index test: {init:?}");
        return None;
    }
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
    Some(scratch)
}

fn find_git(scratch: &Scratch) -> Option<Git> {
    match Git::find(&scratch.work) {
        Ok(git) => Some(git),
        Err(unavailable) => {
            eprintln!("skipping Git-dependent index test: {}", unavailable.0);
            None
        }
    }
}

fn test_config(sparse_checkout: bool) -> GitConfig {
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
        object_format: ObjectFormat::Sha1,
        ref_storage: RefStorage::Files,
        sparse_checkout,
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

fn output_text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone())
        .unwrap()
        .trim()
        .to_owned()
}

fn id_from_hex(text: &str) -> GitId {
    let bytes = hex::decode(text).unwrap();
    let format = match bytes.len() {
        20 => ObjectFormat::Sha1,
        32 => ObjectFormat::Sha256,
        other => panic!("unexpected hex length {other}"),
    };
    GitId::new(format, &bytes).unwrap()
}

fn head_tree(scratch: &Scratch) -> GitId {
    id_from_hex(&output_text(&git_ok(
        scratch,
        &["rev-parse", "HEAD^{tree}"],
    )))
}

fn head_id(scratch: &Scratch) -> GitId {
    id_from_hex(&output_text(&git_ok(scratch, &["rev-parse", "HEAD"])))
}

fn commit_file(scratch: &Scratch, path: &str, content: &str) {
    fs::write(scratch.work.join(path), content).unwrap();
    git_ok(scratch, &["add", path]);
    git_ok(scratch, &["commit", "--quiet", "-m", path]);
}

fn write_tree(scratch: &Scratch) -> GitId {
    id_from_hex(&output_text(&git_ok(scratch, &["write-tree"])))
}

fn ls_files_t(scratch: &Scratch) -> String {
    output_text(&git_ok(scratch, &["ls-files", "-t"]))
}

fn status_porcelain(scratch: &Scratch) -> String {
    output_text(&git_ok(scratch, &["status", "--porcelain"]))
}

fn capture_with_write_tree_output(name: &str, output: &str) -> Result<CaptureOutcome, CliError> {
    let scratch = Scratch::new(name);
    fs::create_dir_all(scratch.git_dir()).unwrap();
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do\n    if [ \"$arg\" = version ]; then\n        echo 'git version 2.40.0'\n        exit 0\n    fi\n    if [ \"$arg\" = write-tree ]; then\n        printf '%s' '{output}'\n        exit 0\n    fi\ndone\nexit 0\n"
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\n:scan\r\nif \"%~1\"==\"\" exit /b 0\r\nif \"%~1\"==\"version\" (\r\n  echo git version 2.40.0\r\n  exit /b 0\r\n)\r\nif \"%~1\"==\"write-tree\" (\r\n  <nul set /p\"={output}\"\r\n  exit /b 0\r\n)\r\nshift\r\ngoto scan\r\n"
    );
    let _bin_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("index-write-tree");
    let fake = fake_git(_bin_dir.path(), "git-write-tree", &unix, &windows);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &fake);
    let git = Git::find(&scratch.work).unwrap();
    capture_staged_with(&git, None, None, &FAST)
}

/// Removes Windows' verbatim canonical-path prefix for batch files.
#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

/// Resolves the real Git binary on PATH.
fn which_git() -> Option<PathBuf> {
    let out = if cfg!(windows) {
        Command::new("where").arg("git").output().ok()?
    } else {
        Command::new("which").arg("git").output().ok()?
    };
    let text = String::from_utf8(out.stdout).ok()?;
    let first = text.lines().next()?.trim().to_owned();
    let path = PathBuf::from(first);
    path.exists().then_some(path)
}

/// A logging wrapper around the real Git: every invocation appends its
/// arguments to `log`, then runs the real binary.
fn logging_git(log: &Path) -> Option<(pqvcs_cli_git::git::binary::test_support::TestDir, PathBuf)> {
    let real = which_git()?;
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\necho \"$@\" >> {}\nexec {} \"$@\"\n",
        pqvcs_cli_git::git::binary::test_support::shell_quote(log),
        pqvcs_cli_git::git::binary::test_support::shell_quote(&real)
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\necho %* >> \"{}\"\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(log),
        batch_path(&real)
    );
    let bin_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("index-logging-git");
    let shim = fake_git(bin_dir.path(), "git-logging", &unix, &windows);
    Some((bin_dir, shim))
}

#[cfg(unix)]
fn debug_entry(scratch: &Scratch, path: &str) -> String {
    let text = output_text(&git_ok(scratch, &["ls-files", "--debug"]));
    let start = text
        .find(&format!("{path}\n"))
        .unwrap_or_else(|| panic!("missing {path} in {text}"));
    let tail = &text[start..];
    let end = tail[1..]
        .find("\n  ctime:")
        .map_or(tail.len(), |next| next + 1);
    tail[..end].to_owned()
}

mod dirc_codec;
mod part_1;
mod part_2;
#[cfg(unix)]
mod racy_tests;
mod skip_worktree_prune;
mod writer_retry_tests;
