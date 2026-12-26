//! Integration tests for `ord workspace` (`add`, `list`, `forget`,
//! `update-stale`), `pqvcs/view/v3` encoding, concurrent `ord agent` runs
//! across workspaces, stale workspace recovery, and colocated linked Git
//! worktrees.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
#[cfg(unix)]
use std::thread;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::git::{colocated_repo, git_ok, ok, ord_command};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn ord_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> Command {
    let mut cmd = ord_command(ord, args);
    cmd.current_dir(dir);
    cmd
}

fn run_ord_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> Output {
    ord_in(ord, dir, args).output().unwrap()
}

#[test]
fn workspace_lifecycle_preserves_v1_for_single_workspace_and_uses_v3_for_multi() {
    let ord = OrdHarness::new("ws-lifecycle");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial commit"]));

    // Single-workspace repos must continue encoding View as pqvcs/view/v1.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view_id = idx.current_view().unwrap();
        let raw = repo.store().get(view_id).unwrap();
        let tag = b"pqvcs/view/v1";
        assert!(
            raw.windows(tag.len()).any(|w| w == tag),
            "expected pqvcs/view/v1 for single-workspace repo"
        );
    }

    // Add a secondary workspace.
    let ws2 = ord.work().parent().unwrap().join("ws2");
    let add_out = ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));
    assert!(
        stdout(&add_out).contains("added workspace worker"),
        "{}",
        stdout(&add_out)
    );
    assert_eq!(fs::read_to_string(ws2.join("base.txt")).unwrap(), "v1\n");

    // Multi-workspace repo now encodes View as pqvcs/view/v3.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view_id = idx.current_view().unwrap();
        let raw = repo.store().get(view_id).unwrap();
        let tag = b"pqvcs/view/v3";
        assert!(
            raw.windows(tag.len()).any(|w| w == tag),
            "expected pqvcs/view/v3 after adding second workspace"
        );
    }

    // List workspaces from both default and worker.
    let list_default = ok(ord_command(&ord, &["workspace", "list"]));
    let list_text = stdout(&list_default);
    assert!(list_text.contains("* default:"), "{list_text}");
    assert!(list_text.contains("  worker:"), "{list_text}");

    let list_worker = ok(ord_in(&ord, &ws2, &["workspace", "list", "--json"]));
    let json_text = stdout(&list_worker);
    assert!(
        json_text.contains("\"name\":\"worker\",\"current\":true"),
        "{json_text}"
    );

    // Edit & save in worker; default working copy must remain isolated.
    fs::write(ws2.join("worker_only.txt"), b"from worker\n").unwrap();
    ok(ord_in(&ord, &ws2, &["save", "-m", "worker save"]));
    assert!(!ord.work().join("worker_only.txt").exists());

    // Offline verify passes across v1 and v3 views and WORKSPACE ops.
    ok(ord_command(&ord, &["verify"]));

    // Forget the secondary workspace.
    ok(ord_command(&ord, &["workspace", "forget", "worker"]));
    let list_after = ok(ord_command(&ord, &["workspace", "list"]));
    assert!(
        !stdout(&list_after).contains("worker"),
        "{}",
        stdout(&list_after)
    );

    // Accessing the forgotten workspace reports an error cleanly.
    let forgotten = run_ord_in(&ord, &ws2, &["status"]);
    assert!(!forgotten.status.success());
    assert!(
        stderr(&forgotten).contains("forgotten"),
        "{}",
        stderr(&forgotten)
    );

    ok(ord_command(&ord, &["verify"]));
}

#[cfg(unix)]
#[test]
fn concurrent_agent_runs_across_separate_workspaces_do_not_block_or_mix_attribution() {
    let ord = OrdHarness::new("ws-concurrent-agents");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));

    let ws2 = ord.work().parent().unwrap().join("ws-agent-2");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "agent2",
        ],
    ));

    let dir1 = ord.work().to_path_buf();
    let dir2 = ws2.clone();
    let mut cmd1 = ord_in(
        &ord,
        &dir1,
        &[
            "agent",
            "--",
            "sh",
            "-c",
            "sleep 0.2; echo from-default > default_file.txt",
        ],
    );
    let mut cmd2 = ord_in(
        &ord,
        &dir2,
        &[
            "agent",
            "--",
            "sh",
            "-c",
            "sleep 0.2; echo from-agent2 > agent2_file.txt",
        ],
    );

    let t1 = thread::spawn(move || cmd1.output().unwrap());
    let t2 = thread::spawn(move || cmd2.output().unwrap());

    let out1 = t1.join().unwrap();
    let out2 = t2.join().unwrap();

    assert!(
        out1.status.success(),
        "default agent failed:\nstdout: {}\nstderr: {}",
        stdout(&out1),
        stderr(&out1)
    );
    assert!(
        out2.status.success(),
        "ws2 agent failed:\nstdout: {}\nstderr: {}",
        stdout(&out2),
        stderr(&out2)
    );

    // Files stay isolated to their respective workspaces.
    assert!(dir1.join("default_file.txt").exists());
    assert!(!dir1.join("agent2_file.txt").exists());
    assert!(dir2.join("agent2_file.txt").exists());
    assert!(!dir2.join("default_file.txt").exists());

    // Both runs are recorded and offline verification passes.
    let agent_list = ok(ord_command(&ord, &["agent", "list", "--json"]));
    let list_json = stdout(&agent_list);
    assert!(list_json.contains("\"runs\":["), "{list_json}");
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn stale_workspace_is_detected_and_recovered_with_update_stale() {
    let ord = OrdHarness::new("ws-stale");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v1"]));

    let ws2 = ord.work().parent().unwrap().join("ws-stale-2");
    ok(ord_command(
        &ord,
        &["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"],
    ));

    // Edit in ws2 and snapshot via status (or save a commit in ws2).
    fs::write(ws2.join("ws2.txt"), b"feature\n").unwrap();
    ok(ord_in(&ord, &ws2, &["save", "-m", "ws2 feature"]));

    // Advance default to v2.
    fs::write(ord.work().join("file.txt"), b"v2\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v2"]));

    // Rebase ws2's feature commit (and its working-copy descendant) from default onto @- (v2),
    // making ws2 stale on disk.
    let ws2_feature_rev = {
        let repo = Repo::open(&ws2, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view_id = idx.current_view().unwrap();
        let view =
            pqvcs_kernel::history::View::decode(&repo.store().get(view_id).unwrap()).unwrap();
        let wc_rev = view.workspace(b"ws2").unwrap().clone();
        let wc_change =
            pqvcs_kernel::history::Change::decode(&repo.store().get(&wc_rev).unwrap()).unwrap();
        let feature_rev = wc_change.parents.first().unwrap();
        hex::encode(&feature_rev.digest()[..6])
    };
    ok(ord_command(
        &ord,
        &["rebase", "-s", &ws2_feature_rev, "-d", "@-"],
    ));

    // Running a writing command in ws2 detects the stale working copy.
    let stale_out = run_ord_in(&ord, &ws2, &["save", "-m", "should fail"]);
    assert!(!stale_out.status.success());
    assert!(
        stderr(&stale_out).contains("update-stale"),
        "{}",
        stderr(&stale_out)
    );

    // Running `ord workspace update-stale` brings ws2 up to date.
    let update_out = ok(ord_in(&ord, &ws2, &["workspace", "update-stale"]));
    assert!(
        stdout(&update_out).contains("updated workspace ws2"),
        "{}",
        stdout(&update_out)
    );
    assert_eq!(fs::read_to_string(ws2.join("file.txt")).unwrap(), "v2\n");
    assert_eq!(
        fs::read_to_string(ws2.join("ws2.txt")).unwrap(),
        "feature\n"
    );

    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn colocated_linked_git_worktree_creation_attachment_and_sync() {
    let ord = colocated_repo("ws-colocated");
    fs::write(ord.work().join("README.md"), b"initial\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    // 1. `ord workspace add` creates a linked Git worktree automatically.
    let wt1 = ord.work().parent().unwrap().join("wt1");
    let add_out = ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "wt1",
            "--json",
        ],
    ));
    let add_json = stdout(&add_out);
    assert!(add_json.contains("\"git_worktree\":true"), "{add_json}");
    assert!(
        wt1.join(".git").is_file(),
        "linked worktree .git must be a gitfile"
    );
    let exclude = fs::read_to_string(ord.work().join(".git/info/exclude")).unwrap();
    assert!(exclude.lines().any(|l| l == "/.ord/"), "{exclude}");

    // Work inside wt1 and sync with Git.
    fs::write(wt1.join("wt1.txt"), b"from wt1\n").unwrap();
    ok(ord_in(&ord, &wt1, &["save", "-m", "wt1 commit"]));
    ok(ord_in(&ord, &wt1, &["git", "sync"]));

    // 2. Attach an already-existing linked Git worktree.
    let wt2 = ord.work().parent().unwrap().join("wt2");
    git_ok(
        &ord,
        &["worktree", "add", "--detach", wt2.to_str().unwrap(), "HEAD"],
    );
    ok(ord_command(
        &ord,
        &["workspace", "add", wt2.to_str().unwrap(), "--name", "wt2"],
    ));
    assert!(wt2.join(".ord/workspace").is_file());

    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn workspace_add_rolls_back_atomically_on_failure() {
    let ord = OrdHarness::new("ws-atomic");
    ok(ord_command(&ord, &["init", "--no-git"]));
    fs::write(ord.work().join("a.txt"), b"a\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "init"]));

    // Target path is a regular file, not a directory.
    let blocking_file = ord.work().parent().unwrap().join("not-a-dir");
    fs::write(&blocking_file, b"file").unwrap();

    let out = run_ord_in(
        &ord,
        &ord.work(),
        &[
            "workspace",
            "add",
            blocking_file.to_str().unwrap(),
            "--name",
            "broken",
        ],
    );
    assert!(!out.status.success());

    // Shared View must not contain the failed workspace.
    let list_out = ok(ord_command(&ord, &["workspace", "list"]));
    assert!(
        !stdout(&list_out).contains("broken"),
        "{}",
        stdout(&list_out)
    );
    ok(ord_command(&ord, &["verify"]));
}

#[cfg(unix)]
#[test]
fn workspace_add_and_rollback_succeed_with_ord_git_and_nonexistent_path() {
    use std::os::unix::fs::PermissionsExt;

    let git_exe = pqvcs_cli_git::git::binary::find_on_path()
        .expect("real git binary must be on PATH for integration tests");

    let ord = colocated_repo("ws-ord-git-isolated");
    fs::write(ord.work().join("README.md"), b"initial\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    // 1. `ord workspace add` succeeds when ORD_GIT is set and PATH=/nonexistent.
    let wt1 = ord.work().parent().unwrap().join("wt-ord-git");
    let mut add_cmd = ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "wt-ord-git",
            "--json",
        ],
    );
    add_cmd.env("ORD_GIT", &git_exe).env("PATH", "/nonexistent");
    let add_out = add_cmd.output().unwrap();
    assert!(
        add_out.status.success(),
        "ord workspace add failed with ORD_GIT and PATH=/nonexistent:\nstdout: {}\nstderr: {}",
        stdout(&add_out),
        stderr(&add_out)
    );
    assert!(
        stdout(&add_out).contains("\"git_worktree\":true"),
        "{}",
        stdout(&add_out)
    );
    assert!(wt1.join(".git").is_file());
    assert!(wt1.join(".ord/workspace").is_file());

    // 2. Rollback worktree removal also succeeds with ORD_GIT and PATH=/nonexistent.
    // Remove `/.ord/` from `.git/info/exclude` and make it read-only so
    // `colocate::add_exclude_for_root` fails right after `git worktree add`.
    let exclude_path = ord.work().join(".git/info/exclude");
    let original_exclude = fs::read_to_string(&exclude_path).unwrap();
    fs::write(&exclude_path, "# empty exclude\n").unwrap();
    fs::set_permissions(&exclude_path, fs::Permissions::from_mode(0o444)).unwrap();

    let wt_rollback = ord.work().parent().unwrap().join("wt-rollback");
    let mut rollback_cmd = ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt_rollback.to_str().unwrap(),
            "--name",
            "wt-rollback",
        ],
    );
    rollback_cmd
        .env("ORD_GIT", &git_exe)
        .env("PATH", "/nonexistent");
    let rollback_out = rollback_cmd.output().unwrap();

    // Restore permissions and content before asserting so cleanup always works.
    fs::set_permissions(&exclude_path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&exclude_path, original_exclude).unwrap();

    assert!(
        !rollback_out.status.success(),
        "expected workspace add to fail when .git/info/exclude is read-only"
    );
    assert!(
        !wt_rollback.exists(),
        "rollback should have removed linked Git worktree at {}",
        wt_rollback.display()
    );
    assert!(
        !ord.work().join(".git/worktrees/wt-rollback").exists(),
        "rollback should have unregistered linked Git worktree metadata"
    );
}
