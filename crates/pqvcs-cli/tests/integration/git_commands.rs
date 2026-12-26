use std::ffi::OsString;
use std::fs;
use std::process::{Command, Output};
use std::sync::OnceLock;

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::cli_git_colocate::git_ok;
#[cfg(unix)]
use crate::cli_git_colocate::ord_command;
use pqvcs_cli_test_support::git::{append_git_config, init_git, isolate_git, RepoTemplate};
use pqvcs_cli_test_support::git::{colocated_repo, colocated_with_save_repo, ok_ord_in_process};
use pqvcs_cli_test_support::{binary, shared_keys, OrdHarness};

pub(crate) fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    pqvcs_cli_test_support::git::run_ord_in_process(ord, args)
}

fn colocated_with_save(name: &str) -> OrdHarness {
    colocated_with_save_repo(name)
}

fn merge_in_progress(ord: &OrdHarness) {
    fs::write(
        ord.work().join(".git/MERGE_HEAD"),
        b"0123456789012345678901234567890123456789\n",
    )
    .unwrap();
}

fn assert_merge_refusal(out: &Output) {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Git merge is in progress"), "{stderr}");
    assert!(stderr.contains("--force"), "{stderr}");
}

fn op_count(ord: &OrdHarness) -> usize {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

#[test]
fn restore_refuses_during_git_operation_unless_forced() {
    let ord = colocated_with_save("git-restore-in-progress");
    merge_in_progress(&ord);
    let before = op_count(&ord);

    assert_merge_refusal(&run_ord(&ord, &["restore"]));
    assert_eq!(op_count(&ord), before);

    let forced = run_ord(&ord, &["restore", "--force"]);
    assert!(forced.status.success(), "{forced:?}");
}

#[test]
fn undo_refuses_during_git_operation_unless_forced() {
    let ord = colocated_with_save("git-undo-in-progress");
    merge_in_progress(&ord);
    let before = op_count(&ord);

    assert_merge_refusal(&run_ord(&ord, &["undo"]));
    assert_eq!(op_count(&ord), before);

    let forced = run_ord(&ord, &["undo", "--force"]);
    assert!(forced.status.success(), "{forced:?}");
}

#[test]
fn undo_run_refuses_during_git_operation_unless_forced() {
    let ord = colocated_with_save("git-undo-run-in-progress");
    merge_in_progress(&ord);
    let before = op_count(&ord);

    assert_merge_refusal(&run_ord(&ord, &["undo", "--run", "abcdef", "--yes"]));
    assert_eq!(op_count(&ord), before);

    let forced = run_ord(&ord, &["undo", "--run", "abcdef", "--yes", "--force"]);
    let stderr = String::from_utf8_lossy(&forced.stderr);
    assert!(!stderr.contains("Git merge is in progress"), "{stderr}");
    assert!(stderr.contains("unknown agent run"), "{stderr}");
}

#[test]
fn undo_in_a_noncolocated_repository_ignores_git_markers() {
    let ord = OrdHarness::shared("git-undo-no-git");
    init_git(&ord, "false");
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init", "--no-git"]);
    assert!(!ord.work().join(".ord/git/config").exists());
    merge_in_progress(&ord);

    let out = run_ord(&ord, &["undo"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("Git merge is in progress"), "{stderr}");
    assert!(stderr.contains("nothing to undo"), "{stderr}");
}

fn git_id(hex_text: &[u8]) -> GitId {
    let bytes = hex::decode(String::from_utf8_lossy(hex_text).trim()).unwrap();
    GitId::new(ObjectFormat::Sha1, &bytes).unwrap()
}

fn add_attached_topic_sync_point(ord: &OrdHarness, first_git: GitId) {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let parent = view.branch(b"main").unwrap().clone();
    let mut branches = view.branches().to_vec();
    branches.push((b"topic".to_vec(), parent));
    let imported = View::new(view.working_copy.clone(), branches).unwrap();
    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Attached(b"refs/heads/topic".to_vec()),
        vec![
            (b"refs/heads/main".to_vec(), first_git.clone()),
            (b"refs/heads/topic".to_vec(), first_git),
        ],
        vec![],
        vec![],
    )
    .unwrap();
    let sync_id = repo.store().put(&sync.encode().unwrap()).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::GIT_IMPORT,
        &imported,
        &[sync_id],
        None,
    )
    .unwrap();
}

#[test]
fn save_moves_the_attached_sync_point_branch_instead_of_main() {
    let ord = colocated_with_save("git-save-attached-branch");
    let first = git_ok(&ord, &["rev-parse", "HEAD"]);
    git_ok(&ord, &["branch", "topic"]);
    git_ok(&ord, &["symbolic-ref", "HEAD", "refs/heads/topic"]);
    add_attached_topic_sync_point(&ord, git_id(&first));

    fs::write(ord.work().join("note.txt"), b"two\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "two"]);

    let main = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
    let topic = git_ok(&ord, &["rev-parse", "refs/heads/topic"]);
    let head = git_ok(&ord, &["rev-parse", "HEAD"]);
    let symbolic = git_ok(&ord, &["symbolic-ref", "HEAD"]);
    assert_eq!(main, first);
    assert_ne!(topic, first);
    assert_eq!(head, topic);
    assert_eq!(symbolic, b"refs/heads/topic\n");
}

fn agent_command_for_helper(ord: &OrdHarness, helper: &str, exit_code: &str) -> Command {
    let helper_binary = std::env::current_exe().unwrap();
    let mut args: Vec<OsString> = ["agent", "--name", "idle", "--hours", "1", "--"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(helper_binary.into_os_string());
    for arg in [helper, "--exact", "--ignored", "--nocapture"] {
        args.push(OsString::from(arg));
    }
    let mut command = ord.command(args);
    isolate_git(&mut command, ord);
    command
        .env("ORD_AGENT_CHILD_WORK", ord.work())
        .env("ORD_AGENT_CHILD_EXIT", exit_code);
    command
}

fn idle_agent_command(ord: &OrdHarness, exit_code: &str) -> Command {
    agent_command_for_helper(
        ord,
        "git_commands::agent_end_snapshot_child_helper",
        exit_code,
    )
}

#[test]
#[ignore]
fn agent_end_snapshot_child_helper() {
    if let Some(work) = std::env::var_os("ORD_AGENT_CHILD_WORK") {
        fs::write(
            std::path::Path::new(&work).join("agent-wc.txt"),
            b"edited\n",
        )
        .unwrap();
    }
    if let Ok(code) = std::env::var("ORD_AGENT_CHILD_EXIT") {
        std::process::exit(code.parse().unwrap());
    }
}

#[test]
fn colocated_agent_run_finalizes_and_preserves_child_status() {
    let ord = colocated_repo("git-agent-finalizes");

    let out = idle_agent_command(&ord, "7").output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(7),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let start = idx
        .ops()
        .iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .unwrap();
    let end = idx.ops().last().unwrap();
    assert_eq!(end.op_type, op_type::RUN_END);
    assert_eq!(end.signer, start.signer);
    assert_eq!(end.run, start.run);
    assert!(
        idx.ops().iter().any(|op| {
            op.op_type == op_type::SNAPSHOT
                && op.position > start.position
                && op.position < end.position
                && op.signer == start.signer
                && op.run == start.run
        }),
        "end snapshot should be recorded under the agent key"
    );
    assert!(
        idx.ops().iter().all(|op| op.op_type != op_type::RUN_CLOSED),
        "run should end under the agent key, not close as dead"
    );
}

#[test]
#[ignore]
fn agent_git_commit_child_helper() {
    let work = std::env::var_os("ORD_AGENT_CHILD_WORK").unwrap();
    let work = std::path::Path::new(&work);
    fs::write(work.join("agent-committed.txt"), b"committed\n").unwrap();
    for args in [
        &["add", "agent-committed.txt"][..],
        &["commit", "-q", "-m", "agent commit"][..],
    ] {
        let out = Command::new("git")
            .current_dir(work)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }
}

#[test]
fn colocated_agent_git_commits_are_imported_as_the_agent_key() {
    let ord = colocated_repo("git-agent-import-warning");

    let out = agent_command_for_helper(&ord, "git_commands::agent_git_commit_child_helper", "0")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let start = idx
        .ops()
        .iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .unwrap();
    assert!(
        idx.ops().iter().any(|op| {
            op.op_type == op_type::RUN_END
                && op.position > start.position
                && op.signer == start.signer
                && op.run == start.run
        }),
        "the agent run should end under the agent key"
    );
    let imports: Vec<_> = idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::GIT_IMPORT && op.position > start.position)
        .collect();
    assert!(
        !imports.is_empty(),
        "a Git commit made during the agent run must be imported before the run ends"
    );
    assert!(
        imports
            .iter()
            .all(|op| op.signer == start.signer && op.run == start.run),
        "imports inside the run must be signed by its agent key: {imports:?}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("Git import is unavailable"),
        "real import must not warn that it was skipped: {stderr}"
    );
}

#[test]
#[ignore]
fn agent_child_helper() {
    let work = std::env::var_os("ORD_AGENT_CHILD_WORK").unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&work)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    };
    fs::write(std::path::Path::new(&work).join("agent-one.txt"), b"one\n").unwrap();
    git(&["add", "agent-one.txt"]);
    git(&["commit", "-q", "-m", "agent one"]);
    let sync = Command::new(binary())
        .current_dir(&work)
        .args(["git", "sync"])
        .output()
        .unwrap();
    assert!(sync.status.success(), "{sync:?}");
    fs::write(std::path::Path::new(&work).join("agent-two.txt"), b"two\n").unwrap();
    git(&["add", "agent-two.txt"]);
    git(&["commit", "-q", "-m", "agent two"]);
}

#[test]
fn agent_imports_git_work_inside_and_at_end_as_the_agent_key() {
    let ord = colocated_repo("git-agent-import");
    let helper = std::env::current_exe().unwrap();
    let mut args: Vec<OsString> = ["agent", "--name", "git import", "--hours", "1", "--"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(helper.into());
    args.push(OsString::from("git_commands::agent_child_helper"));
    args.extend(["--exact", "--ignored", "--nocapture"].map(OsString::from));
    let mut command = ord.command(args);
    isolate_git(&mut command, &ord);
    command.env("ORD_AGENT_CHILD_WORK", ord.work());
    let out = command.output().unwrap();
    assert!(out.status.success(), "{out:?}");

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let start = idx
        .ops()
        .iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .unwrap();
    let imports: Vec<_> = idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::GIT_IMPORT && op.position > start.position)
        .collect();
    assert!(imports.len() >= 2, "{imports:?}");
    assert!(
        imports
            .iter()
            .all(|op| op.signer == start.signer && op.run == start.run),
        "{imports:?}"
    );
    assert_eq!(git_ok(&ord, &["show", "HEAD:agent-two.txt"]), b"two\n");
}

#[test]
fn status_rejects_leading_hyphen_symbolic_head_in_reftable_repo() {
    let version_out = Command::new("git").arg("version").output().unwrap();
    assert!(version_out.status.success(), "{version_out:?}");
    let version_text = String::from_utf8_lossy(&version_out.stdout);
    let version = version_text.strip_prefix("git version ").unwrap();
    let mut parts = version.split('.');
    let major = parts.next().unwrap().parse::<u32>().unwrap();
    let minor = parts.next().unwrap().parse::<u32>().unwrap();
    if (major, minor) < (2, 45) {
        eprintln!("skipping reftable status test: installed git is older than 2.45");
        return;
    }

    let ord = OrdHarness::shared("git-status-reftable-leading-hyphen");
    git_ok(
        &ord,
        &[
            "init",
            "--quiet",
            "--template=",
            "--ref-format=reftable",
            "-b",
            "main",
        ],
    );
    git_ok(&ord, &["config", "--local", "core.autocrlf", "false"]);
    git_ok(&ord, &["commit", "--allow-empty", "-q", "-m", "initial"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);

    let reftable_dir = ord.work().join(".git").join("reftable");
    let old_target = b"refs/heads/main";
    let new_target = b"--sort=bad/keys";
    assert_eq!(old_target.len(), new_target.len());
    let mut patched = false;
    for entry in fs::read_dir(&reftable_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("ref") {
            continue;
        }
        let mut data = fs::read(&path).unwrap();
        if let Some(pos) = data.windows(old_target.len()).position(|w| w == old_target) {
            data[pos..pos + old_target.len()].copy_from_slice(new_target);
            fs::write(&path, &data).unwrap();
            patched = true;
            break;
        }
    }
    assert!(patched, "failed to locate refs/heads/main in reftable");

    let out = run_ord(&ord, &["status"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid Git HEAD ref name"), "{stderr}");
    assert!(!stderr.contains("unknown field name"), "{stderr}");
}

fn git_supports_reftable() -> bool {
    let version_out = Command::new("git").arg("version").output().unwrap();
    assert!(version_out.status.success(), "{version_out:?}");
    let version_text = String::from_utf8_lossy(&version_out.stdout);
    let version = version_text.strip_prefix("git version ").unwrap();
    let mut parts = version.split('.');
    let major = parts.next().unwrap().parse::<u32>().unwrap();
    let minor = parts.next().unwrap().parse::<u32>().unwrap();
    (major, minor) >= (2, 45)
}

static COLOCATED_FILES_BACKEND: OnceLock<RepoTemplate> = OnceLock::new();
static COLOCATED_REFTABLE_BACKEND: OnceLock<RepoTemplate> = OnceLock::new();

fn colocated_with_backend(name: &str, ref_format: &str) -> OrdHarness {
    let cell = match ref_format {
        "files" => &COLOCATED_FILES_BACKEND,
        "reftable" => &COLOCATED_REFTABLE_BACKEND,
        other => panic!("unexpected ref_format: {other}"),
    };
    cell.get_or_init(|| {
        RepoTemplate::sharing_keys(
            &format!("git-commands-{ref_format}-template"),
            shared_keys(),
            |ord| {
                git_ok(
                    ord,
                    &[
                        "init",
                        "--quiet",
                        "--template=",
                        &format!("--ref-format={ref_format}"),
                        "-b",
                        "main",
                    ],
                );
                append_git_config(
                    ord,
                    "\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
                );
                fs::write(ord.work().join("note.txt"), b"one\n").unwrap();
                git_ok(ord, &["add", "note.txt"]);
                git_ok(ord, &["commit", "-q", "-m", "one"]);
                pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["init"]);
                pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["git", "sync"]);
            },
        )
    })
    .instantiate(name)
}

fn current_working_copy_parents(ord: &OrdHarness) -> Vec<pqvcs_kernel::hash::ObjectId> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let wc = pqvcs_kernel::history::Change::decode(&repo.store().get(&view.working_copy).unwrap())
        .unwrap();
    wc.parents
}

fn assert_orphan_branch_flow(name: &str, ref_format: &str) {
    let ord = colocated_with_backend(name, ref_format);
    let main_before = git_ok(&ord, &["rev-parse", "refs/heads/main"]);

    git_ok(&ord, &["switch", "--orphan", "fresh"]);
    let status_out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_text.contains("  branch: fresh (unborn)\n"),
        "expected unborn fresh branch in status:\n{status_text}"
    );
    assert!(
        status_text.contains("  HEAD: none\n"),
        "expected HEAD: none for unborn branch:\n{status_text}"
    );
    assert_eq!(
        git_ok(&ord, &["symbolic-ref", "HEAD"]),
        b"refs/heads/fresh\n"
    );
    assert!(
        current_working_copy_parents(&ord).is_empty(),
        "working copy parents should be empty on unborn branch"
    );

    fs::write(ord.work().join("fresh.txt"), b"hello fresh\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "first on fresh"]);

    assert_eq!(
        git_ok(&ord, &["symbolic-ref", "HEAD"]),
        b"refs/heads/fresh\n"
    );
    let fresh_commit = git_ok(&ord, &["rev-parse", "refs/heads/fresh"]);
    let head_commit = git_ok(&ord, &["rev-parse", "HEAD"]);
    assert_eq!(head_commit, fresh_commit);
    assert_ne!(fresh_commit, main_before);
    assert_eq!(git_ok(&ord, &["rev-parse", "refs/heads/main"]), main_before);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
}

fn assert_unmanaged_symbolic_head_flow(name: &str, ref_format: &str) {
    let ord = colocated_with_backend(name, ref_format);
    let main_commit = git_ok(&ord, &["rev-parse", "refs/heads/main"]);

    // Create a commit on an unmanaged symbolic ref without advancing main.
    git_ok(&ord, &["checkout", "--detach", "-q", "refs/heads/main"]);
    fs::write(ord.work().join("feature.txt"), b"from feature\n").unwrap();
    git_ok(&ord, &["add", "feature.txt"]);
    git_ok(&ord, &["commit", "-q", "-m", "feature commit"]);
    let feature_commit = git_ok(&ord, &["rev-parse", "HEAD"]);
    let feature_hex = String::from_utf8_lossy(&feature_commit).trim().to_owned();
    git_ok(&ord, &["update-ref", "refs/custom/feature", &feature_hex]);
    git_ok(&ord, &["symbolic-ref", "HEAD", "refs/custom/feature"]);

    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);

    assert_eq!(
        git_ok(&ord, &["symbolic-ref", "HEAD"]),
        b"refs/custom/feature\n"
    );
    assert_eq!(git_ok(&ord, &["rev-parse", "refs/heads/main"]), main_commit);
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let mapping = pqvcs_cli::git::mapping::load(&repo, &idx).unwrap();
        let mapped_rev = mapping
            .revision_for_git(&git_id(&feature_commit))
            .expect("unmanaged HEAD commit must be imported into mapping")
            .clone();
        assert_eq!(current_working_copy_parents(&ord), vec![mapped_rev]);
    }

    let ops_after_sync = op_count(&ord);
    let status_out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_text.contains("  branch: refs/custom/feature\n"),
        "expected unmanaged ref name in status:\n{status_text}"
    );
    assert!(
        status_text.contains(&format!("  HEAD: {}\n", &feature_hex[..12])),
        "expected resolved HEAD commit in status:\n{status_text}"
    );
    assert_eq!(
        git_ok(&ord, &["symbolic-ref", "HEAD"]),
        b"refs/custom/feature\n"
    );
    assert_eq!(
        op_count(&ord),
        ops_after_sync,
        "repeated status on unchanged unmanaged symbolic HEAD should not record extra ops"
    );

    // Move the unmanaged ref in Git to a new commit and verify subsequent sync imports it.
    fs::write(ord.work().join("feature.txt"), b"from feature v2\n").unwrap();
    git_ok(&ord, &["add", "feature.txt"]);
    git_ok(&ord, &["commit", "-q", "-m", "feature commit 2"]);
    let feature_commit_2 = git_ok(&ord, &["rev-parse", "HEAD"]);
    assert_eq!(
        git_ok(&ord, &["rev-parse", "refs/custom/feature"]),
        feature_commit_2
    );

    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
    assert_eq!(
        git_ok(&ord, &["symbolic-ref", "HEAD"]),
        b"refs/custom/feature\n"
    );
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let mapping = pqvcs_cli::git::mapping::load(&repo, &idx).unwrap();
        let mapped_rev_2 = mapping
            .revision_for_git(&git_id(&feature_commit_2))
            .expect("updated unmanaged HEAD commit must be imported into mapping")
            .clone();
        assert_eq!(current_working_copy_parents(&ord), vec![mapped_rev_2]);
    }

    // Saving in Ordinality while on an unmanaged symbolic HEAD must detach HEAD
    // at the new exported commit without modifying refs/custom/feature.
    fs::write(ord.work().join("feature.txt"), b"saved via ord\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "save from unmanaged"]);

    let mut sym = Command::new("git");
    sym.current_dir(ord.work())
        .args(["symbolic-ref", "-q", "HEAD"]);
    isolate_git(&mut sym, &ord);
    let sym_out = sym.output().unwrap();
    assert!(
        !sym_out.status.success(),
        "HEAD must be detached after ord save from unmanaged symbolic HEAD"
    );
    let detached_head = git_ok(&ord, &["rev-parse", "HEAD"]);
    assert_ne!(detached_head, feature_commit_2);
    assert_eq!(
        git_ok(&ord, &["rev-parse", "refs/custom/feature"]),
        feature_commit_2,
        "unmanaged ref must never be modified by ord export"
    );
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn orphan_branch_status_and_save_preserves_head_in_files_repo() {
    assert_orphan_branch_flow("git-orphan-files", "files");
}

#[test]
fn orphan_branch_status_and_save_preserves_head_in_reftable_repo() {
    if !git_supports_reftable() {
        eprintln!("skipping reftable orphan branch test: installed git is older than 2.45");
        return;
    }
    assert_orphan_branch_flow("git-orphan-reftable", "reftable");
}

#[test]
fn unmanaged_symbolic_head_sync_and_save_in_files_repo() {
    assert_unmanaged_symbolic_head_flow("git-unmanaged-head-files", "files");
}

#[test]
fn unmanaged_symbolic_head_sync_and_save_in_reftable_repo() {
    if !git_supports_reftable() {
        eprintln!("skipping reftable unmanaged HEAD test: installed git is older than 2.45");
        return;
    }
    assert_unmanaged_symbolic_head_flow("git-unmanaged-head-reftable", "reftable");
}

fn git_in(dir: &std::path::Path, ord: &OrdHarness, args: &[&str]) -> Vec<u8> {
    let mut command = Command::new("git");
    command.current_dir(dir).args(args);
    isolate_git(&mut command, ord);
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "git {args:?} in {} failed: {out:?}",
        dir.display()
    );
    out.stdout
}

fn ok_stdout(ord: &OrdHarness, args: &[&str]) -> String {
    let out = pqvcs_cli_test_support::git::ok_ord_in_process(ord, args);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub(crate) fn setup_colocated_with_bare_remote(
    name: &str,
) -> (OrdHarness, std::path::PathBuf, std::path::PathBuf) {
    let ord = colocated_with_save(name);
    let base = ord.work().parent().unwrap().to_path_buf();
    let bare = base.join("remote.git");
    let peer = base.join("peer");
    fs::create_dir_all(&bare).unwrap();
    git_in(&bare, &ord, &["init", "--bare", "--quiet", "-b", "main"]);

    git_ok(&ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git_ok(&ord, &["push", "-q", "-u", "origin", "main"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);

    git_in(
        &base,
        &ord,
        &[
            "clone",
            "--quiet",
            bare.to_str().unwrap(),
            peer.to_str().unwrap(),
        ],
    );
    git_in(&peer, &ord, &["config", "user.name", "Peer"]);
    git_in(&peer, &ord, &["config", "user.email", "peer@example.com"]);
    (ord, bare, peer)
}

#[test]
fn remote_fetch_imports_refs_for_log_rebase_and_keeps_remotes_readonly() {
    let (ord, _bare, peer) = setup_colocated_with_bare_remote("git-remote-fetch-rebase");

    // Advance main on the remote via the peer clone.
    fs::write(peer.join("upstream.txt"), b"from upstream\n").unwrap();
    git_in(&peer, &ord, &["add", "upstream.txt"]);
    git_in(&peer, &ord, &["commit", "-q", "-m", "upstream commit"]);
    git_in(&peer, &ord, &["push", "-q", "origin", "main"]);
    let upstream_oid = String::from_utf8(git_in(&peer, &ord, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();

    // Create a local feature branch with a commit before fetching.
    git_ok(&ord, &["checkout", "-q", "-b", "feat"]);
    fs::write(ord.work().join("feat.txt"), b"feature work\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "feature commit"]);

    // Fetch via ord git fetch: imports fetched commits and refs/remotes/origin/main.
    let fetch_out = run_ord(&ord, &["git", "fetch"]);
    assert!(fetch_out.status.success(), "{fetch_out:?}");
    let fetch_stdout = String::from_utf8_lossy(&fetch_out.stdout);
    assert!(fetch_stdout.contains("Fetched from Git"), "{fetch_stdout}");

    // `ord log -r origin/main` resolves the remote-tracking ref and displays its label.
    let log_out = run_ord(&ord, &["log", "-r", "origin/main"]);
    assert!(log_out.status.success(), "{log_out:?}");
    let log_stdout = String::from_utf8_lossy(&log_out.stdout);
    assert!(log_stdout.contains("upstream commit"), "{log_stdout}");
    assert!(log_stdout.contains("origin/main"), "{log_stdout}");

    // `ord rebase -d origin/main` rebases the feature change onto origin/main.
    let rebase_out = run_ord(&ord, &["rebase", "-s", "feat", "-d", "origin/main"]);
    assert!(rebase_out.status.success(), "{rebase_out:?}");
    assert_eq!(
        fs::read_to_string(ord.work().join("upstream.txt")).unwrap(),
        "from upstream\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("feat.txt")).unwrap(),
        "feature work\n"
    );

    // Local export must never overwrite or delete refs/remotes/origin/main.
    let remote_ref_after =
        String::from_utf8(git_ok(&ord, &["rev-parse", "refs/remotes/origin/main"]))
            .unwrap()
            .trim()
            .to_owned();
    assert_eq!(remote_ref_after, upstream_oid);
}

#[test]
fn status_reports_upstream_ahead_behind_counts() {
    let (ord, _bare, peer) = setup_colocated_with_bare_remote("git-status-upstream");

    let status_up_to_date = ok_stdout(&ord, &["status"]);
    assert!(
        status_up_to_date.contains("tracking origin/main, up to date"),
        "{status_up_to_date}"
    );

    // Local commit -> ahead 1.
    fs::write(ord.work().join("local.txt"), b"local\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "local one"]);
    let status_ahead = ok_stdout(&ord, &["status"]);
    assert!(
        status_ahead.contains("tracking origin/main, ahead 1)"),
        "{status_ahead}"
    );

    // Remote commit + fetch -> ahead 1, behind 1.
    fs::write(peer.join("remote.txt"), b"remote\n").unwrap();
    git_in(&peer, &ord, &["add", "remote.txt"]);
    git_in(&peer, &ord, &["commit", "-q", "-m", "remote one"]);
    git_in(&peer, &ord, &["push", "-q", "origin", "main"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "fetch"]);

    let status_diverged = ok_stdout(&ord, &["status"]);
    assert!(
        status_diverged.contains("tracking origin/main, ahead 1, behind 1)"),
        "{status_diverged}"
    );
}

#[test]
fn clean_tracked_status_spawns_zero_git_children_when_synced_and_ahead() {
    let (ord, _bare, _peer) = setup_colocated_with_bare_remote("git-status-zero-spawn");

    // Warm config-cache with an initial status run.
    let warm = ok_stdout(&ord, &["status"]);
    assert!(warm.contains("tracking origin/main, up to date"), "{warm}");

    let log_path = ord.work().parent().unwrap().join("status-git-spawns.log");
    let real_git_path = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let bin_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("status-zero-spawn");
    let wrapper = pqvcs_cli_git::git::binary::test_support::fake_git(
        bin_dir.path(),
        "git-status-log",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&log_path),
            pqvcs_cli_git::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    let mut env = pqvcs_cli_git::git::binary::test_support::EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    // Refresh config-cache once for the wrapper executable path.
    let _ = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);

    // 1. Clean synced tracked `ord status` and `ord status --no-snapshot` spawn zero Git children.
    fs::write(&log_path, b"").unwrap();
    let synced =
        String::from_utf8(pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]).stdout)
            .unwrap();
    assert!(
        synced.contains("tracking origin/main, up to date"),
        "{synced}"
    );
    let spawns = fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        spawns.trim().is_empty(),
        "clean synced tracked `ord status` must spawn zero git children, got:\n{spawns}"
    );

    fs::write(&log_path, b"").unwrap();
    let synced_ro = String::from_utf8(
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status", "--no-snapshot"]).stdout,
    )
    .unwrap();
    assert!(
        synced_ro.contains("tracking origin/main, up to date"),
        "{synced_ro}"
    );
    let spawns_ro = fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        spawns_ro.trim().is_empty(),
        "clean synced tracked `ord status --no-snapshot` must spawn zero git children, got:\n{spawns_ro}"
    );

    // 2. Advance local branch by 2 loose commits; clean tracked `ord status` spawns zero Git children.
    for i in 1..=2 {
        fs::write(ord.work().join(format!("ahead-{i}.txt")), format!("{i}\n")).unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["save", "-m", &format!("ahead {i}")],
        );
    }
    fs::write(&log_path, b"").unwrap();
    let ahead =
        String::from_utf8(pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]).stdout)
            .unwrap();
    assert!(ahead.contains("tracking origin/main, ahead 2)"), "{ahead}");
    let spawns_ahead = fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        spawns_ahead.trim().is_empty(),
        "clean ahead tracked `ord status` must spawn zero git children, got:\n{spawns_ahead}"
    );
}

#[test]
fn readonly_commands_warn_on_stderr_when_git_is_stale_without_mutating_repo() {
    let ord = colocated_with_save("git-stale-readonly");

    // Advance Git directly without running `ord git sync`.
    fs::write(ord.work().join("direct.txt"), b"direct git commit\n").unwrap();
    git_ok(&ord, &["add", "direct.txt"]);
    git_ok(&ord, &["commit", "-q", "-m", "direct git commit"]);
    let ops_before = op_count(&ord);

    for args in [
        &["log"][..],
        &["who"][..],
        &["file", "show", "note.txt"][..],
        &["git", "mapping", "--json"][..],
    ] {
        let out = run_ord(&ord, args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        if args == ["git", "mapping", "--json"] {
            assert!(stderr.is_empty(), "{args:?} stderr: {stderr}");
            assert!(
                stdout.trim_start().starts_with('{')
                    && stdout.contains("\"entries\"")
                    && stdout.contains("\"warnings\"")
                    && stdout.contains("colocated Git state has moved since the last sync"),
                "invalid json stdout: {stdout}"
            );
        } else {
            assert!(
                stderr.contains("colocated Git state has moved since the last sync"),
                "{args:?} stderr: {stderr}"
            );
            assert!(
                !stdout.contains("colocated Git state has moved since the last sync"),
                "{args:?} stdout: {stdout}"
            );
        }
    }
    assert_eq!(op_count(&ord), ops_before);

    // After syncing, read-only commands emit no staleness warning.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
    let clean_log = run_ord(&ord, &["log"]);
    assert!(clean_log.status.success(), "{clean_log:?}");
    let clean_stderr = String::from_utf8_lossy(&clean_log.stderr);
    assert!(
        !clean_stderr.contains("colocated Git state has moved since the last sync"),
        "{clean_stderr}"
    );
}

#[test]
fn git_push_and_git_push_stack_export_and_update_remote_refs() {
    let (ord, bare, peer) = setup_colocated_with_bare_remote("git-push-and-stack");

    // 1. Single-branch `ord git push` exports local save and updates bare remote + remote-tracking ref.
    fs::write(ord.work().join("pushed.txt"), b"hello\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "push main"]);
    let push_out = run_ord(&ord, &["git", "push"]);
    assert!(push_out.status.success(), "{push_out:?}");
    let local_main = String::from_utf8(git_ok(&ord, &["rev-parse", "refs/heads/main"]))
        .unwrap()
        .trim()
        .to_owned();
    let bare_main = String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/main"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(local_main, bare_main);
    let status_after_push = ok_stdout(&ord, &["status"]);
    assert!(
        status_after_push.contains("tracking origin/main, up to date"),
        "{status_after_push}"
    );

    // 2. Build a 2-branch stack (feat-1 -> feat-2) and push both.
    git_ok(&ord, &["checkout", "-q", "-b", "feat-1"]);
    fs::write(ord.work().join("f1.txt"), b"f1\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "feat 1"]);
    git_ok(&ord, &["checkout", "-q", "-b", "feat-2"]);
    fs::write(ord.work().join("f2.txt"), b"f2\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "feat 2"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "push", "--stack"]);

    // Advance origin/main on the remote via peer.
    git_in(&peer, &ord, &["pull", "-q", "origin", "main"]);
    fs::write(peer.join("base.txt"), b"new base\n").unwrap();
    git_in(&peer, &ord, &["add", "base.txt"]);
    git_in(&peer, &ord, &["commit", "-q", "-m", "new base"]);
    git_in(&peer, &ord, &["push", "-q", "origin", "main"]);

    // Fetch and rebase the stack onto origin/main.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "fetch"]);
    ok_ord_in_process(&ord, &["rebase", "-s", "feat-1", "-d", "origin/main"]);

    // Push the rewritten stack with `ord git push --stack` (uses --force-with-lease).
    let stack_push = run_ord(&ord, &["git", "push", "--stack"]);
    assert!(stack_push.status.success(), "{stack_push:?}");
    let stack_stdout = String::from_utf8_lossy(&stack_push.stdout);
    assert!(
        stack_stdout.contains("--force-with-lease"),
        "{stack_stdout}"
    );

    // Verify bare remote has the rebased feat-1 and feat-2, while main was NOT pushed backwards.
    let local_f1 = String::from_utf8(git_ok(&ord, &["rev-parse", "refs/heads/feat-1"]))
        .unwrap()
        .trim()
        .to_owned();
    let local_f2 = String::from_utf8(git_ok(&ord, &["rev-parse", "refs/heads/feat-2"]))
        .unwrap()
        .trim()
        .to_owned();
    let bare_f1 = String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/feat-1"]))
        .unwrap()
        .trim()
        .to_owned();
    let bare_f2 = String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/feat-2"]))
        .unwrap()
        .trim()
        .to_owned();
    let bare_main_after = String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/main"]))
        .unwrap()
        .trim()
        .to_owned();
    let peer_main = String::from_utf8(git_in(&peer, &ord, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(local_f1, bare_f1);
    assert_eq!(local_f2, bare_f2);
    assert_eq!(bare_main_after, peer_main);

    // Remote-tracking refs are immediately synced into Ordinality (no staleness warning).
    let log_f2 = run_ord(&ord, &["log", "-r", "origin/feat-2"]);
    assert!(log_f2.status.success(), "{log_f2:?}");
    let log_f2_stdout = String::from_utf8_lossy(&log_f2.stdout);
    let log_f2_stderr = String::from_utf8_lossy(&log_f2.stderr);
    assert!(log_f2_stdout.contains("origin/feat-2"), "{log_f2_stdout}");
    assert!(
        !log_f2_stderr.contains("colocated Git state has moved since the last sync"),
        "{log_f2_stderr}"
    );
}

#[cfg(unix)]
fn write_unix_git_wrapper(path: &std::path::Path, script: &str) {
    use std::os::unix::fs::PermissionsExt;

    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
fn shell_quote_path(path: &std::path::Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

#[cfg(unix)]
#[test]
fn concurrent_reads_succeed_while_fetch_and_push_block_on_slow_remote() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let (ord, bare, peer) = setup_colocated_with_bare_remote("git-concurrent-slow-remote");

    // Advance main on the remote via peer so `ord git fetch` transfers a commit.
    fs::write(peer.join("slow-upstream.txt"), b"from upstream\n").unwrap();
    git_in(&peer, &ord, &["add", "slow-upstream.txt"]);
    git_in(&peer, &ord, &["commit", "-q", "-m", "slow upstream commit"]);
    git_in(&peer, &ord, &["push", "-q", "origin", "main"]);

    let real_git = pqvcs_cli::git::binary::find_on_path().expect("git binary on PATH");
    let wrapper = ord.work().parent().unwrap().join("slow-git-wrapper.sh");
    let script = format!(
        "#!/bin/sh\n\
         subcmd=\"\"\n\
         skip_next=0\n\
         for arg in \"$@\"; do\n\
           if [ \"$skip_next\" -eq 1 ]; then\n\
             skip_next=0\n\
             continue\n\
           fi\n\
           case \"$arg\" in\n\
             -c) skip_next=1 ;;\n\
             --git-dir=*|--work-tree=*|-*) ;;\n\
             *)\n\
               subcmd=\"$arg\"\n\
               break\n\
               ;;\n\
           esac\n\
         done\n\
         if [ \"$subcmd\" = \"fetch\" ] || [ \"$subcmd\" = \"push\" ]; then\n\
           : > \"$ORD_TEST_STARTED\"\n\
           i=0\n\
           while [ ! -f \"$ORD_TEST_RELEASE\" ] && [ \"$i\" -lt 300 ]; do\n\
             sleep 0.05\n\
             i=$((i + 1))\n\
           done\n\
         fi\n\
         exec {} \"$@\"\n",
        shell_quote_path(&real_git)
    );
    write_unix_git_wrapper(&wrapper, &script);

    // 1. Slow `ord git fetch`: concurrent `ord status` and `ord log` complete within 1s.
    let fetch_started = ord.work().parent().unwrap().join("fetch.started");
    let fetch_release = ord.work().parent().unwrap().join("fetch.release");
    let mut fetch_cmd = ord_command(&ord, &["git", "fetch"]);
    fetch_cmd
        .env("ORD_GIT", &wrapper)
        .env("ORD_TEST_STARTED", &fetch_started)
        .env("ORD_TEST_RELEASE", &fetch_release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let fetch_child = fetch_cmd.spawn().unwrap();

    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while !fetch_started.exists() {
        assert!(
            Instant::now() < wait_deadline,
            "timed out waiting for slow git fetch subprocess to start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let status_start = Instant::now();
    let status_out = run_ord(&ord, &["status"]);
    let status_elapsed = status_start.elapsed();
    assert!(status_out.status.success(), "{status_out:?}");
    assert!(
        status_elapsed < Duration::from_secs(1),
        "concurrent ord status took {status_elapsed:?} during blocked fetch"
    );

    let log_start = Instant::now();
    let log_out = run_ord(&ord, &["log"]);
    let log_elapsed = log_start.elapsed();
    assert!(log_out.status.success(), "{log_out:?}");
    assert!(
        log_elapsed < Duration::from_secs(1),
        "concurrent ord log took {log_elapsed:?} during blocked fetch"
    );

    fs::write(&fetch_release, b"go\n").unwrap();
    let fetch_out = fetch_child.wait_with_output().unwrap();
    assert!(fetch_out.status.success(), "{fetch_out:?}");
    let fetched_log = ok_stdout(&ord, &["log", "-r", "origin/main"]);
    assert!(
        fetched_log.contains("slow upstream commit"),
        "{fetched_log}"
    );

    // 2. Slow `ord git push`: concurrent `ord status` and `ord log` complete within 1s.
    git_ok(&ord, &["checkout", "-q", "-b", "feat-slow"]);
    fs::write(ord.work().join("slow-push.txt"), b"slow push\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "slow push commit"]);

    let push_started = ord.work().parent().unwrap().join("push.started");
    let push_release = ord.work().parent().unwrap().join("push.release");
    let mut push_cmd = ord_command(&ord, &["git", "push", "-u", "origin", "feat-slow"]);
    push_cmd
        .env("ORD_GIT", &wrapper)
        .env("ORD_TEST_STARTED", &push_started)
        .env("ORD_TEST_RELEASE", &push_release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let push_child = push_cmd.spawn().unwrap();

    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while !push_started.exists() {
        assert!(
            Instant::now() < wait_deadline,
            "timed out waiting for slow git push subprocess to start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let status_start = Instant::now();
    let status_out = run_ord(&ord, &["status"]);
    let status_elapsed = status_start.elapsed();
    assert!(status_out.status.success(), "{status_out:?}");
    assert!(
        status_elapsed < Duration::from_secs(1),
        "concurrent ord status took {status_elapsed:?} during blocked push"
    );

    let log_start = Instant::now();
    let log_out = run_ord(&ord, &["log"]);
    let log_elapsed = log_start.elapsed();
    assert!(log_out.status.success(), "{log_out:?}");
    assert!(
        log_elapsed < Duration::from_secs(1),
        "concurrent ord log took {log_elapsed:?} during blocked push"
    );

    fs::write(&push_release, b"go\n").unwrap();
    let push_out = push_child.wait_with_output().unwrap();
    assert!(push_out.status.success(), "{push_out:?}");
    let local_feat = String::from_utf8(git_ok(&ord, &["rev-parse", "refs/heads/feat-slow"]))
        .unwrap()
        .trim()
        .to_owned();
    let bare_feat = String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/feat-slow"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(local_feat, bare_feat);
}

#[cfg(unix)]
#[test]
fn remote_fetch_and_push_preserve_stderr_on_exit_zero() {
    let (ord, _bare, _peer) = setup_colocated_with_bare_remote("git-stderr-passthrough");
    let real_git = pqvcs_cli::git::binary::find_on_path().expect("git binary on PATH");
    let wrapper = ord.work().parent().unwrap().join("banner-git-wrapper.sh");
    let script = format!(
        "#!/bin/sh\n\
         subcmd=\"\"\n\
         skip_next=0\n\
         for arg in \"$@\"; do\n\
           if [ \"$skip_next\" -eq 1 ]; then\n\
             skip_next=0\n\
             continue\n\
           fi\n\
           case \"$arg\" in\n\
             -c) skip_next=1 ;;\n\
             --git-dir=*|--work-tree=*|-*) ;;\n\
             *)\n\
               subcmd=\"$arg\"\n\
               break\n\
               ;;\n\
           esac\n\
         done\n\
         if [ \"$subcmd\" = \"fetch\" ]; then\n\
           printf 'remote: Fetching banner from upstream\\n' >&2\n\
         elif [ \"$subcmd\" = \"push\" ]; then\n\
           printf 'remote: Create a pull request for feat-banner:\\nremote:   https://example.invalid/org/repo/pull/new/feat-banner\\n' >&2\n\
         fi\n\
         exec {} \"$@\"\n",
        shell_quote_path(&real_git)
    );
    write_unix_git_wrapper(&wrapper, &script);

    let mut fetch_cmd = ord_command(&ord, &["git", "fetch"]);
    fetch_cmd.env("ORD_GIT", &wrapper);
    let fetch_out = fetch_cmd.output().unwrap();
    assert!(fetch_out.status.success(), "{fetch_out:?}");
    let fetch_stderr = String::from_utf8_lossy(&fetch_out.stderr);
    assert!(
        fetch_stderr.contains("remote: Fetching banner from upstream"),
        "expected fetch remote banner on stderr:\n{fetch_stderr}"
    );

    git_ok(&ord, &["checkout", "-q", "-b", "feat-banner"]);
    fs::write(ord.work().join("banner.txt"), b"banner\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "banner commit"]);

    let mut push_cmd = ord_command(&ord, &["git", "push", "-u", "origin", "feat-banner"]);
    push_cmd.env("ORD_GIT", &wrapper);
    let push_out = push_cmd.output().unwrap();
    assert!(push_out.status.success(), "{push_out:?}");
    let push_stderr = String::from_utf8_lossy(&push_out.stderr);
    assert!(
        push_stderr.contains("https://example.invalid/org/repo/pull/new/feat-banner"),
        "expected pull request URL on stderr:\n{push_stderr}"
    );
}

#[test]
fn git_push_stack_excludes_trunk_by_default_and_supports_dry_run_and_include_trunk() {
    let (ord, bare, _peer) = setup_colocated_with_bare_remote("git-stack-trunk-and-dry-run");
    let bare_main_before =
        String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/main"]))
            .unwrap()
            .trim()
            .to_owned();

    // Advance local `main` ahead of `origin/main` so trunk is eligible unless excluded.
    fs::write(ord.work().join("local-main.txt"), b"local main commit\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "local main ahead"]);
    let local_main = String::from_utf8(git_ok(&ord, &["rev-parse", "refs/heads/main"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_ne!(local_main, bare_main_before);

    // Build a 2-branch stack on top of local `main`.
    git_ok(&ord, &["checkout", "-q", "-b", "feat-1"]);
    fs::write(ord.work().join("f1.txt"), b"f1\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "feat 1"]);
    git_ok(&ord, &["checkout", "-q", "-b", "feat-2"]);
    fs::write(ord.work().join("f2.txt"), b"f2\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "feat 2"]);

    // `--dry-run` and `-n` preview the remote, non-trunk branches, and `--force-with-lease`
    // without touching the bare remote.
    for dry_run_flag in ["--dry-run", "-n"] {
        let preview = run_ord(&ord, &["git", "push", "--stack", dry_run_flag]);
        assert!(preview.status.success(), "{preview:?}");
        let preview_stdout = String::from_utf8_lossy(&preview.stdout);
        assert!(preview_stdout.contains("Would push "), "{preview_stdout}");
        assert!(preview_stdout.contains("feat-1"), "{preview_stdout}");
        assert!(preview_stdout.contains("feat-2"), "{preview_stdout}");
        assert!(preview_stdout.contains("to origin"), "{preview_stdout}");
        assert!(
            preview_stdout.contains("--force-with-lease"),
            "{preview_stdout}"
        );
        assert!(
            !preview_stdout.contains("main"),
            "dry-run stack preview should exclude trunk main:\n{preview_stdout}"
        );

        let bare_refs = String::from_utf8(git_in(
            &bare,
            &ord,
            &["for-each-ref", "--format=%(refname)"],
        ))
        .unwrap();
        assert!(!bare_refs.contains("refs/heads/feat-1"), "{bare_refs}");
        assert!(!bare_refs.contains("refs/heads/feat-2"), "{bare_refs}");
        let bare_main_still =
            String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/main"]))
                .unwrap()
                .trim()
                .to_owned();
        assert_eq!(bare_main_still, bare_main_before);
    }

    // `ord git push --stack` pushes feat-1 and feat-2 while leaving `main` untouched on the remote.
    let stack_out = run_ord(&ord, &["git", "push", "--stack"]);
    assert!(stack_out.status.success(), "{stack_out:?}");
    let stack_stdout = String::from_utf8_lossy(&stack_out.stdout);
    assert!(stack_stdout.contains("feat-1"), "{stack_stdout}");
    assert!(stack_stdout.contains("feat-2"), "{stack_stdout}");
    assert!(
        !stack_stdout.contains("main"),
        "stack push should exclude trunk main by default:\n{stack_stdout}"
    );
    let bare_main_after_stack =
        String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/main"]))
            .unwrap()
            .trim()
            .to_owned();
    assert_eq!(bare_main_after_stack, bare_main_before);
    let bare_f1 = String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/feat-1"]))
        .unwrap()
        .trim()
        .to_owned();
    let local_f1 = String::from_utf8(git_ok(&ord, &["rev-parse", "refs/heads/feat-1"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(bare_f1, local_f1);

    // `--include-trunk` explicitly opts local `main` into the stack push.
    let include_out = run_ord(&ord, &["git", "push", "--stack", "--include-trunk"]);
    assert!(include_out.status.success(), "{include_out:?}");
    let bare_main_after_include =
        String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/main"]))
            .unwrap()
            .trim()
            .to_owned();
    assert_eq!(bare_main_after_include, local_main);
}

#[test]
fn git_push_stack_excludes_custom_remote_head_trunk() {
    let (ord, bare, _peer) = setup_colocated_with_bare_remote("git-stack-custom-trunk");

    // Create a custom `develop` trunk branch on origin and point `refs/remotes/origin/HEAD` at it.
    git_ok(&ord, &["checkout", "-q", "-b", "develop"]);
    fs::write(ord.work().join("dev-base.txt"), b"dev base\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "dev base"]);
    ok_ord_in_process(&ord, &["git", "push", "-u", "origin", "develop"]);
    git_ok(
        &ord,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/develop",
        ],
    );
    let bare_develop_before =
        String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/develop"]))
            .unwrap()
            .trim()
            .to_owned();

    // Advance local `develop` ahead of `origin/develop`, then branch `feat-dev` off it.
    fs::write(ord.work().join("dev-local.txt"), b"dev local\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "dev local ahead"]);
    git_ok(&ord, &["checkout", "-q", "-b", "feat-dev"]);
    fs::write(ord.work().join("feat-dev.txt"), b"feat dev\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "feat dev"]);

    let stack_out = run_ord(&ord, &["git", "push", "--stack"]);
    assert!(stack_out.status.success(), "{stack_out:?}");
    let bare_develop_after =
        String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/develop"]))
            .unwrap()
            .trim()
            .to_owned();
    assert_eq!(
        bare_develop_after, bare_develop_before,
        "custom refs/remotes/origin/HEAD trunk should be excluded from --stack"
    );
    let bare_feat = String::from_utf8(git_in(&bare, &ord, &["rev-parse", "refs/heads/feat-dev"]))
        .unwrap()
        .trim()
        .to_owned();
    let local_feat = String::from_utf8(git_ok(&ord, &["rev-parse", "refs/heads/feat-dev"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(bare_feat, local_feat);
}
