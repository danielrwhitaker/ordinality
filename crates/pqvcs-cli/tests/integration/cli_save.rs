//! CLI integration tests for `ord save` (Requirements 11.1 to 11.3, 8.11).

use std::fs;

use pqvcs_cli::commands::save::{save_with_terminal_for_test, SaveArgs};
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::{
    current_view, init_repo_with_snapshot as init_repo, inspect, load as get, ok_output as ok,
    op_types, set_case_insensitive, stdout, write_work as write, OrdHarness,
};

fn current_change(repo: &Repo, idx: &OpIndex) -> Change {
    get(repo, &current_view(repo, idx).working_copy)
}

fn save_op_created(ord: &OrdHarness) -> Vec<ObjectId> {
    inspect(ord, |_, idx| {
        idx.ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::SAVE)
            .unwrap()
            .created
            .clone()
    })
}

fn tree_entry(
    repo: &Repo,
    root: &ObjectId,
    path: &str,
) -> Option<pqvcs_kernel::history::TreeEntry> {
    let mut tree = root.clone();
    let mut parts = path.split('/');
    let mut part = parts.next().unwrap();
    loop {
        let decoded: Tree = get(repo, &tree);
        let entry = decoded.get(part.as_bytes())?.clone();
        if let Some(next) = parts.next() {
            if entry.kind != EntryKind::Directory {
                return None;
            }
            tree = entry.target;
            part = next;
        } else {
            return Some(entry);
        }
    }
}

pub(super) fn saved_description_and_child(ord: &OrdHarness) -> (Change, Change, View) {
    inspect(ord, |repo, idx| {
        let created = idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::SAVE)
            .unwrap()
            .created
            .clone();
        let described: Change = get(repo, &created[0]);
        let child: Change = get(repo, &created[1]);
        let view = current_view(repo, idx);
        (described, child, view)
    })
}

fn open_write(ord: &OrdHarness) -> (Repo, OpIndex, pqvcs_cli::keys::Signer) {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
    (repo, idx, signer)
}

fn put_main_elsewhere(ord: &OrdHarness, main: ObjectId) {
    let (repo, mut idx, signer) = open_write(ord);
    let view = current_view(&repo, &idx);
    let current: Change = get(&repo, &view.working_copy);
    let revision = repo
        .store()
        .put(
            &Change {
                id: current.id,
                parents: current.parents.clone(),
                predecessors: vec![view.working_copy.clone()],
                tree: current.tree.clone(),
                description: current.description.clone(),
                time: SystemClock.now(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let next = View::new(revision.clone(), vec![(b"main".to_vec(), main)]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
}

fn set_size_limit_zero(ord: &OrdHarness) {
    let path = ord.work().join(".ord/config");
    let text = fs::read_to_string(&path).unwrap();
    fs::write(
        path,
        text.replace("max_new_file_size = 1048576", "max_new_file_size = 0"),
    )
    .unwrap();
}

fn config_path_exists(ord: &OrdHarness, path: &str) -> bool {
    inspect(ord, |repo, idx| {
        let change = current_change(repo, idx);
        tree_entry(repo, &change.tree, path).is_some()
    })
}

#[test]
fn save_records_two_revisions_description_main_and_escaped_output() {
    let ord = OrdHarness::shared("save-two-revisions");
    init_repo(&ord);
    write(&ord, "a.txt", b"one");
    let out = ok(ord.run_in_process(["save", "-m", "first\nmessage"]));
    let text = stdout(&out);
    assert!(text.starts_with("saved "), "{text}");
    assert!(
        text.contains(" (1 added, 0 modified, 0 deleted): first\\x0amessage\n"),
        "{text}"
    );
    let id = text
        .strip_prefix("saved ")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert_eq!(id.len(), 8);
    assert!(id.bytes().all(|b| (b'k'..=b'z').contains(&b)));

    let types = op_types(&ord);
    assert_eq!(types, [op_type::INIT, op_type::SAVE]);
    let (described, child, view) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"first\nmessage");
    assert_eq!(described.predecessors.len(), 1);
    assert_eq!(child.parents, save_op_created(&ord)[..1]);
    assert!(child.predecessors.is_empty());
    assert!(child.description.is_empty());
    assert_eq!(child.tree, described.tree);
    assert_eq!(view.working_copy, save_op_created(&ord)[1]);
    assert_eq!(view.branch(b"main"), Some(&save_op_created(&ord)[0]));
}

#[test]
fn save_moves_main_when_it_points_at_the_parent() {
    let ord = OrdHarness::shared("save-main-follows");
    init_repo(&ord);
    write(&ord, "a", b"one");
    ok(ord.run_in_process(["save", "-m", "one"]));
    let first = save_op_created(&ord)[0].clone();
    write(&ord, "a", b"two");
    ok(ord.run_in_process(["save", "-m", "two"]));
    let second = save_op_created(&ord)[0].clone();
    assert_ne!(first, second);
    inspect(&ord, |repo, idx| {
        assert_eq!(current_view(repo, idx).branch(b"main"), Some(&second));
    });
}

#[test]
fn save_leaves_main_when_it_points_elsewhere() {
    let ord = OrdHarness::shared("save-main-stays");
    init_repo(&ord);
    write(&ord, "a", b"one");
    ok(ord.run_in_process(["save", "-m", "one"]));
    let first = save_op_created(&ord)[0].clone();
    write(&ord, "a", b"two");
    ok(ord.run_in_process(["save", "-m", "two"]));
    put_main_elsewhere(&ord, first.clone());
    write(&ord, "a", b"three");
    ok(ord.run_in_process(["save", "-m", "three"]));
    inspect(&ord, |repo, idx| {
        assert_eq!(current_view(repo, idx).branch(b"main"), Some(&first));
    });
}

#[test]
fn nothing_to_save_and_allow_empty() {
    let ord = OrdHarness::shared("save-empty");
    init_repo(&ord);
    let out = ord.run_in_process(["save", "-m", "nothing"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing to save"));
    assert_eq!(op_types(&ord), [op_type::INIT]);

    ok(ord.run_in_process(["save", "--allow-empty", "-m", "empty"]));
    assert_eq!(op_types(&ord), [op_type::INIT, op_type::SAVE]);
    let (described, child, _) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"empty");
    assert!(described.parents.is_empty());
    assert_eq!(child.tree, described.tree);

    let before = op_types(&ord).len();
    let out = ord.run_in_process(["save", "-m", "again"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(op_types(&ord).len(), before);
}

#[test]
fn include_adds_a_large_file_and_tracked_growth_needs_no_include() {
    let ord = OrdHarness::shared("save-include-large");
    init_repo(&ord);
    let big = vec![7u8; 2 * 1024 * 1024];
    write(&ord, "big.bin", &big);
    let out = ord.run_in_process(["save", "-m", "skipped"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!config_path_exists(&ord, "big.bin"));

    ok(ord.run_in_process(["save", "--include", "big.bin", "-m", "big"]));
    assert!(config_path_exists(&ord, "big.bin"));

    let bigger = vec![8u8; 2 * 1024 * 1024 + 1];
    write(&ord, "big.bin", &bigger);
    ok(ord.run_in_process(["save", "-m", "bigger"]));
    assert!(config_path_exists(&ord, "big.bin"));
}

#[test]
fn zero_size_limit_adds_a_large_file_without_include() {
    let ord = OrdHarness::shared("save-limit-zero");
    init_repo(&ord);
    set_size_limit_zero(&ord);
    write(&ord, "big.bin", &vec![9u8; 2 * 1024 * 1024]);
    ok(ord.run_in_process(["save", "-m", "big"]));
    assert!(config_path_exists(&ord, "big.bin"));
}

#[test]
fn include_is_relative_to_the_command_directory() {
    let ord = OrdHarness::shared("save-include-subdir");
    init_repo(&ord);
    write(&ord, "dir/big.bin", &vec![5u8; 2 * 1024 * 1024]);
    let cwd = ord.work().join("dir");
    ok(ord
        .command_in(&cwd, ["save", "--include", "big.bin", "-m", "big"])
        .output()
        .unwrap());
    assert!(config_path_exists(&ord, "dir/big.bin"));
}

#[test]
fn include_case_alias_follows_repo_case_sensitivity() {
    let ord = OrdHarness::shared("save-include-case-alias");
    init_repo(&ord);
    let big = vec![6u8; 2 * 1024 * 1024];
    write(&ord, "Big.bin", &big);
    write(&ord, "Sub/Nested.bin", &big);

    set_case_insensitive(&ord, false);
    let out = ord.run_in_process([
        "save",
        "--include",
        "big.bin",
        "--include",
        "sub",
        "-m",
        "miss",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!config_path_exists(&ord, "Big.bin"));
    assert!(!config_path_exists(&ord, "Sub/Nested.bin"));

    set_case_insensitive(&ord, true);
    ok(ord.run_in_process([
        "save",
        "--include",
        "big.bin",
        "--include",
        "sub",
        "-m",
        "hit",
    ]));
    assert!(config_path_exists(&ord, "Big.bin"));
    assert!(config_path_exists(&ord, "Sub/Nested.bin"));
}

#[cfg(windows)]
#[test]
fn include_case_alias_works_on_ntfs_by_default() {
    let ord = OrdHarness::shared("save-include-ntfs-case-alias");
    init_repo(&ord);
    let big = vec![4u8; 2 * 1024 * 1024];
    write(&ord, "Big.bin", &big);
    write(&ord, "tracked.txt", b"edit");

    ok(ord.run_in_process(["save", "--include", "big.bin", "-m", "big"]));
    assert!(config_path_exists(&ord, "Big.bin"));
    assert!(config_path_exists(&ord, "tracked.txt"));

    write(&ord, "Sub/Other.bin", &big);
    let abs_other = ord
        .work()
        .join("sub")
        .join("other.bin")
        .to_string_lossy()
        .to_lowercase();
    ok(ord.run_in_process(["save", "--include", &abs_other, "-m", "abs-big"]));
    assert!(config_path_exists(&ord, "Sub/Other.bin"));
}

#[test]
fn save_recovers_torn_tail_with_stderr_warning_and_sidecar() {
    let ord = OrdHarness::shared("save-torn-tail-warning");
    init_repo(&ord);
    write(&ord, "note.txt", b"hello\n");

    let repo_dir = ord.work().join(".ord");
    let oplog_path = repo_dir.join("oplog");
    let mut torn = fs::read(&oplog_path).unwrap();
    let tail: Vec<u8> = torn.iter().take(40).copied().collect();
    torn.extend_from_slice(&tail);
    fs::write(&oplog_path, &torn).unwrap();

    let out = ok(ord.run_in_process(["save", "-m", "recover tail"]));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("saved "), "unexpected stdout: {stdout}");
    assert!(
        !stdout.contains("warning:"),
        "tail warning must go to stderr, not stdout: {stdout}"
    );
    assert!(
        stderr.contains(
            "ord: warning: discarded 40 bytes of an unacknowledged operation log tail into a sidecar file"
        ),
        "expected torn-tail recovery warning on stderr, got: {stderr}"
    );

    let has_sidecar = fs::read_dir(&repo_dir)
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("oplog.") && name != "oplog"
        });
    assert!(has_sidecar, "expected sidecar file in .ord/");

    ok(ord.run_in_process(["verify"]));
}

#[test]
fn save_prints_added_modified_and_deleted_counts() {
    let ord = OrdHarness::shared("save-counts");
    init_repo(&ord);
    write(&ord, "keep.txt", b"v1");
    write(&ord, "remove.txt", b"gone");
    let first = stdout(&ok(ord.run_in_process(["save", "-m", "initial"])));
    assert!(
        first.contains("(2 added, 0 modified, 0 deleted): initial\n"),
        "{first}"
    );

    write(&ord, "keep.txt", b"v2");
    write(&ord, "new.txt", b"added");
    fs::remove_file(ord.work().join("remove.txt")).unwrap();
    let second = stdout(&ok(ord.run_in_process(["save", "-m", "mixed"])));
    assert!(
        second.contains("(1 added, 1 modified, 1 deleted): mixed\n"),
        "{second}"
    );
}

#[test]
fn save_non_tty_without_message_records_empty_description_without_editor() {
    let ord = OrdHarness::shared("save-non-tty-empty");
    init_repo(&ord);
    write(&ord, "a.txt", b"hello");

    let out = ord
        .command(["save"])
        .env("VISUAL", "nonexistent-editor-binary")
        .env("EDITOR", "nonexistent-editor-binary")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out_text = stdout(&out);
    assert!(
        out_text.contains("(1 added, 0 modified, 0 deleted)\n"),
        "{out_text}"
    );
    let (described, _, _) = saved_description_and_child(&ord);
    assert!(described.description.is_empty());
}

#[test]
fn save_tty_checks_nothing_to_save_and_errors_when_no_editor_configured() {
    let ord = OrdHarness::shared("save-tty-no-editor");
    init_repo(&ord);
    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SaveArgs {
        message: None,
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        verbose: false,
        patch: false,
        paths: Vec::new(),
    };

    let config_home = pqvcs_cli_test_support::TestDir::new("save-tty-no-editor-cfg");
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", config_home.path().as_os_str());
    env.set("PATH", "");
    env.remove("VISUAL");
    env.remove("EDITOR");

    // NothingToSave must trigger before checking for an editor.
    let err = save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap_err();
    assert!(
        matches!(err, pqvcs_cli::CliError::NothingToSave),
        "expected NothingToSave, got {err:?}"
    );

    // With a change present and no $VISUAL/$EDITOR/prefs/PATH fallback,
    // return an actionable error and leave `.ord/oplog` untouched.
    write(&ord, "a.txt", b"hello");
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let err = save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("ord config set --global core.editor"), "{msg}");
    assert!(msg.contains("$VISUAL"), "{msg}");
    assert!(msg.contains("$EDITOR"), "{msg}");
    assert!(msg.contains("-m <MESSAGE>"), "{msg}");
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
}

#[cfg(unix)]
#[test]
fn save_tty_launches_editor_releases_lock_and_picks_up_concurrent_edits() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared("save-tty-editor");
    init_repo(&ord);
    write(&ord, "a.txt", b"first");

    let helper_dir = pqvcs_cli_test_support::TestDir::new("save-editor-script");
    let template_dump = helper_dir.path().join("template.txt");
    let tmp_dir_record = helper_dir.path().join("tmpdir.txt");
    let script = helper_dir.path().join("fake-editor.sh");
    let ord_bin = pqvcs_cli_test_support::binary();
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nset -e\n\
             cp \"$1\" '{}'\n\
             dirname \"$1\" > '{}'\n\
             PQVCS_KEY_DIR='{}' '{}' -C '{}' status >/dev/null\n\
             printf 'second' > '{}'\n\
             printf 'Edited via VISUAL\\n\\n# stripped comment\\n' > \"$1\"\n",
            template_dump.display(),
            tmp_dir_record.display(),
            ord.key_dir().display(),
            ord_bin.display(),
            ord.work().display(),
            ord.work().join("b.txt").display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let mut env = EnvGuard::new();
    env.set("VISUAL", script.as_os_str());
    env.set("EDITOR", "nonexistent-editor-binary");

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SaveArgs {
        message: None,
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        verbose: false,
        patch: false,
        paths: Vec::new(),
    };
    save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();

    // Template pre-filled changed paths as '#' comments.
    let template = fs::read_to_string(&template_dump).unwrap();
    assert!(template.contains("#   A a.txt\n"), "{template}");

    // Temporary editor directory was cleaned up on drop.
    let recorded_dir = fs::read_to_string(&tmp_dir_record).unwrap();
    assert!(
        !std::path::Path::new(recorded_dir.trim()).exists(),
        "editor temp dir still exists: {recorded_dir}"
    );

    // Description was stripped of '#' lines and concurrent edit b.txt was saved.
    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"Edited via VISUAL");
    assert!(config_path_exists(&ord, "a.txt"));
    assert!(config_path_exists(&ord, "b.txt"));
}

#[test]
fn undo_after_save_restores_snapshot_view_with_edits_intact_and_verifies() {
    let ord = OrdHarness::shared("save-then-undo");
    init_repo(&ord);
    write(&ord, "a.txt", b"v1\n");
    ok(ord.run_in_process(["save", "-m", "first"]));

    write(&ord, "a.txt", b"v2\n");
    write(&ord, "b.txt", b"added\n");
    ok(ord.run_in_process(["save", "-m", "second"]));
    assert_eq!(
        op_types(&ord),
        [op_type::INIT, op_type::SAVE, op_type::SAVE]
    );

    // Undo reverts consolidated op_type::SAVE back to the exact pre-save view,
    // and redo restores the saved working copy.
    ok(ord.run_in_process(["undo"]));
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"v1\n");
    assert!(!ord.work().join("b.txt").exists());
    ok(ord.run_in_process(["redo"]));
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"v2\n");
    assert_eq!(fs::read(ord.work().join("b.txt")).unwrap(), b"added\n");

    // Partial-path save still records an intermediate op_type::SNAPSHOT so
    // undo restores the snapshot view with edits intact.
    write(&ord, "a.txt", b"v3\n");
    write(&ord, "c.txt", b"partial\n");
    ok(ord.run_in_process(["save", "a.txt", "-m", "partial"]));
    assert_eq!(
        op_types(&ord).last_chunk::<2>(),
        Some(&[op_type::SNAPSHOT, op_type::SAVE])
    );
    ok(ord.run_in_process(["undo"]));
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"v3\n");
    assert_eq!(fs::read(ord.work().join("c.txt")).unwrap(), b"partial\n");

    // Repository passes full verification.
    ok(ord.run_in_process(["verify"]));
}

#[cfg(unix)]
#[test]
fn save_tty_abort_and_missing_editor_leave_oplog_unchanged_and_defer_hooks() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::new("save-tty-abort-hooks");
    init_repo(&ord);
    write(&ord, "keep.txt", b"v1\n");
    write(&ord, "remove.txt", b"bye\n");
    ok(ord.run_in_process(["save", "-m", "initial"]));

    // Configure a pre-save hook that records every invocation.
    let helper_dir = pqvcs_cli_test_support::TestDir::new("save-abort-helpers");
    let hook_marker = helper_dir.path().join("hook-ran.txt");
    let hook_cmd = format!("printf 'ran\\n' >> '{}'", hook_marker.display());
    ok(ord.run_in_process(["config", "set", "pre_save_hook", &hook_cmd]));

    // Stage unsaved addition, modification, and deletion.
    write(&ord, "added.txt", b"new\n");
    write(&ord, "keep.txt", b"v2\n");
    fs::remove_file(ord.work().join("remove.txt")).unwrap();

    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let wc_state_before = fs::read(ord.work().join(".ord/wc-state")).unwrap();
    let ops_before = op_types(&ord);

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SaveArgs {
        message: None,
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        verbose: false,
        patch: false,
        paths: Vec::new(),
    };

    // 1. Missing editor (no env, no prefs, empty PATH): fails without running hooks or mutating oplog.
    {
        let mut env = EnvGuard::new();
        env.set("ORD_CONFIG_HOME", helper_dir.path().as_os_str());
        env.set("PATH", "");
        env.remove("VISUAL");
        env.remove("EDITOR");
        let err = save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap_err();
        assert!(err
            .to_string()
            .contains("ord config set --global core.editor"));
    }
    assert!(
        !hook_marker.exists(),
        "hook must not run when editor is missing"
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/wc-state")).unwrap(),
        wc_state_before
    );
    assert_eq!(op_types(&ord), ops_before);

    // 2. Editor exits with empty description: aborts without running hooks or mutating oplog.
    let empty_editor = helper_dir.path().join("empty-editor.sh");
    let template_dump = helper_dir.path().join("template.txt");
    fs::write(
        &empty_editor,
        format!(
            "#!/bin/sh\ncp \"$1\" '{}'\nprintf '# only comments\\n' > \"$1\"\n",
            template_dump.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&empty_editor, fs::Permissions::from_mode(0o755)).unwrap();
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", empty_editor.as_os_str());
        let err = save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap_err();
        assert!(err.to_string().contains("empty description"), "{err}");
    }
    let template = fs::read_to_string(&template_dump).unwrap();
    assert!(template.contains("#   A added.txt\n"), "{template}");
    assert!(template.contains("#   M keep.txt\n"), "{template}");
    assert!(template.contains("#   D remove.txt\n"), "{template}");
    assert!(
        !hook_marker.exists(),
        "hook must not run on empty description"
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/wc-state")).unwrap(),
        wc_state_before
    );
    assert_eq!(op_types(&ord), ops_before);

    // 3. Editor exits non-zero: aborts without running hooks or mutating oplog.
    let fail_editor = helper_dir.path().join("fail-editor.sh");
    fs::write(&fail_editor, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&fail_editor, fs::Permissions::from_mode(0o755)).unwrap();
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", fail_editor.as_os_str());
        let err = save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap_err();
        assert!(err.to_string().contains("aborting"), "{err}");
    }
    assert!(!hook_marker.exists(), "hook must not run on editor failure");
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/wc-state")).unwrap(),
        wc_state_before
    );
    assert_eq!(op_types(&ord), ops_before);

    // 4. Editor confirms a non-empty message: hook runs once and save succeeds.
    let ok_editor = helper_dir.path().join("ok-editor.sh");
    fs::write(
        &ok_editor,
        "#!/bin/sh\nprintf 'confirmed save\\n' > \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&ok_editor, fs::Permissions::from_mode(0o755)).unwrap();
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", ok_editor.as_os_str());
        save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();
    }
    assert_eq!(fs::read_to_string(&hook_marker).unwrap(), "ran\n");
    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"confirmed save");
    ok(ord.run_in_process(["verify"]));
}

#[cfg(unix)]
#[test]
fn save_tty_resolves_layered_editor_precedence_and_path_fallback() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::new("save-tty-precedence");
    init_repo(&ord);
    let helper_dir = pqvcs_cli_test_support::TestDir::new("save-precedence-helpers");
    let config_home = ord.dir().join("config-home");

    let make_editor = |name: &str, label: &str| {
        let script = helper_dir.path().join(name);
        fs::write(
            &script,
            format!("#!/bin/sh\nprintf '{label}\\n' > \"$1\"\n"),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        script
    };

    let local_ed = make_editor("local-ed.sh", "from-local");
    let global_ed = make_editor("global-ed.sh", "from-global");
    let fallback_bin = helper_dir.path().join("fallback-bin");
    fs::create_dir_all(&fallback_bin).unwrap();
    let nano_ed = fallback_bin.join("nano");
    fs::write(&nano_ed, "#!/bin/sh\nprintf 'from-nano\\n' > \"$1\"\n").unwrap();
    fs::set_permissions(&nano_ed, fs::Permissions::from_mode(0o755)).unwrap();

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SaveArgs {
        message: None,
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        verbose: false,
        patch: false,
        paths: Vec::new(),
    };

    // 1. OS PATH fallback (`nano`) works when $VISUAL/$EDITOR/prefs are unset.
    write(&ord, "f1.txt", b"1");
    {
        let mut env = EnvGuard::new();
        env.set("ORD_CONFIG_HOME", config_home.as_os_str());
        env.set("PATH", fallback_bin.as_os_str());
        env.remove("VISUAL");
        env.remove("EDITOR");
        save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();
    }
    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"from-nano");

    // 2. Global `core.editor` beats OS PATH fallback.
    ok(ord.run_in_process([
        "config",
        "set",
        "--global",
        "core.editor",
        global_ed.to_str().unwrap(),
    ]));
    write(&ord, "f2.txt", b"2");
    {
        let mut env = EnvGuard::new();
        env.set("ORD_CONFIG_HOME", config_home.as_os_str());
        env.set("PATH", fallback_bin.as_os_str());
        env.remove("VISUAL");
        env.remove("EDITOR");
        save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();
    }
    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"from-global");

    // 3. Local `core.editor` beats global `core.editor`.
    ok(ord.run_in_process([
        "config",
        "set",
        "--local",
        "core.editor",
        local_ed.to_str().unwrap(),
    ]));
    write(&ord, "f3.txt", b"3");
    {
        let mut env = EnvGuard::new();
        env.set("ORD_CONFIG_HOME", config_home.as_os_str());
        env.set("PATH", fallback_bin.as_os_str());
        env.remove("VISUAL");
        env.remove("EDITOR");
        save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();
    }
    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"from-local");
}

#[cfg(unix)]
#[test]
fn save_tty_reuses_pre_editor_scan_and_falls_back_on_concurrent_edit_or_hook() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::new("save-tty-scan-reuse");
    init_repo(&ord);
    write(&ord, "tracked.txt", b"initial-content\n");
    ok(ord.run(["save", "-m", "initial"]));

    let helper_dir = pqvcs_cli_test_support::TestDir::new("save-reuse-helpers");
    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SaveArgs {
        message: None,
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        verbose: false,
        patch: false,
        paths: Vec::new(),
    };

    // 1. No concurrent edits and no hooks: modified file is opened and hashed once.
    write(&ord, "tracked.txt", b"edited-once-val\n");
    let meta = fs::symlink_metadata(ord.work().join("tracked.txt")).unwrap();
    let has_subsec = !pqvcs_cli::wc::state::mtime_ns(&meta).is_multiple_of(1_000_000_000);
    std::thread::sleep(std::time::Duration::from_millis(5));

    let noop_editor = helper_dir.path().join("noop-editor.sh");
    fs::write(
        &noop_editor,
        "#!/bin/sh\nprintf 'reused pre-editor scan\\n' > \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&noop_editor, fs::Permissions::from_mode(0o755)).unwrap();

    pqvcs_cli::wc::scan::reset_file_open_count();
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", noop_editor.as_os_str());
        save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();
    }
    if has_subsec {
        assert_eq!(
            pqvcs_cli::wc::scan::file_open_count(),
            1,
            "interactive ord save must open and hash modified file only once when unchanged"
        );
    }
    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"reused pre-editor scan");

    // 2. Concurrent same-size in-place edit while editor is open: must re-scan and save new bytes.
    write(&ord, "tracked.txt", b"before-editor-1\n");
    std::thread::sleep(std::time::Duration::from_millis(5));
    let edit_during_editor = helper_dir.path().join("edit-during-editor.sh");
    fs::write(
        &edit_during_editor,
        format!(
            "#!/bin/sh\nset -e\n\
             printf 'during-editor-2\\n' > '{}'\n\
             printf 'picked up concurrent edit\\n' > \"$1\"\n",
            ord.work().join("tracked.txt").display()
        ),
    )
    .unwrap();
    fs::set_permissions(&edit_during_editor, fs::Permissions::from_mode(0o755)).unwrap();

    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", edit_during_editor.as_os_str());
        save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();
    }
    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"picked up concurrent edit");
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let mut cache = pqvcs_cli::wc::tree::TreeCache::new(repo.store());
    let mut flat = std::collections::BTreeMap::new();
    cache
        .flatten(
            &described.tree,
            &mut flat,
            None,
            pqvcs_cli::wc::tree::EmptyDirs::Omit,
        )
        .unwrap();
    let saved_bytes =
        pqvcs_kernel::chunk::read_file(repo.store(), &flat[b"tracked.txt".as_slice()].target)
            .unwrap();
    assert_eq!(saved_bytes, b"during-editor-2\n");
    drop(repo);

    // 3. Pre-save hook modifies file: must discard pre-editor scan and save hook's output.
    let hook_cmd = format!(
        "printf 'hook-formatted!\\n' > '{}'",
        ord.work().join("tracked.txt").display()
    );
    ok(ord.run(["config", "set", "pre_save_hook", &hook_cmd]));
    write(&ord, "tracked.txt", b"raw-unformatted\n");
    std::thread::sleep(std::time::Duration::from_millis(5));

    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", noop_editor.as_os_str());
        save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();
    }
    let (described, _, _) = saved_description_and_child(&ord);
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let mut cache = pqvcs_cli::wc::tree::TreeCache::new(repo.store());
    let mut flat = std::collections::BTreeMap::new();
    cache
        .flatten(
            &described.tree,
            &mut flat,
            None,
            pqvcs_cli::wc::tree::EmptyDirs::Omit,
        )
        .unwrap();
    let saved_bytes =
        pqvcs_kernel::chunk::read_file(repo.store(), &flat[b"tracked.txt".as_slice()].target)
            .unwrap();
    assert_eq!(saved_bytes, b"hook-formatted!\n");
    drop(repo);
    ok(ord.run(["verify"]));
}
