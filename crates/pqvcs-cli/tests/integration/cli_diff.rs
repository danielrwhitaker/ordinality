//! Integration tests for top-level `ord diff`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pqvcs_kernel::history::{ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind};
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::fixture::{Built, By};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

/// Snapshots all file paths and contents under `dir` so read-only tests can
/// assert zero mutations.
fn snapshot_dir_bytes(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// Strips ANSI CSI SGR sequences (`\x1b[...m`).
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn diff_working_copy_modified_added_deleted_is_read_only() {
    let ord = OrdHarness::shared("diff-wc-readonly");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("keep.txt"), b"one\ntwo\nthree\n").unwrap();
    fs::write(ord.work().join("remove.txt"), b"gone soon\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Unsaved working-copy edits: modify keep.txt, delete remove.txt, add added.txt.
    fs::write(ord.work().join("keep.txt"), b"one\ntwo edited\nthree\n").unwrap();
    fs::remove_file(ord.work().join("remove.txt")).unwrap();
    fs::write(ord.work().join("added.txt"), b"brand new\nsecond line\n").unwrap();

    let ord_before = snapshot_dir_bytes(&ord.work().join(".ord"));

    let diff = ord.run_in_process(["diff"]);
    assert_eq!(diff.status.code(), Some(0), "{}", stderr(&diff));
    let text = stdout(&diff);
    assert!(
        text.contains("diff --ord a/added.txt b/added.txt"),
        "{text}"
    );
    assert!(text.contains("new file mode 100644"), "{text}");
    assert!(text.contains("+++ b/added.txt"), "{text}");
    assert!(text.contains("+brand new"), "{text}");
    assert!(text.contains("diff --ord a/keep.txt b/keep.txt"), "{text}");
    assert!(text.contains("-two"), "{text}");
    assert!(text.contains("+two edited"), "{text}");
    assert!(
        text.contains("diff --ord a/remove.txt b/remove.txt"),
        "{text}"
    );
    assert!(text.contains("deleted file mode 100644"), "{text}");
    assert!(text.contains("--- a/remove.txt"), "{text}");
    assert!(text.contains("+++ /dev/null"), "{text}");
    assert!(text.contains("-gone soon"), "{text}");
    assert!(!diff.stdout.contains(&0x1b), "piped diff must have no ANSI");

    // Verify --stat output on the same unsaved working-copy edits.
    let stat = ord.run_in_process(["diff", "--stat"]);
    assert_eq!(stat.status.code(), Some(0), "{}", stderr(&stat));
    let stat_text = stdout(&stat);
    assert!(stat_text.contains("A added.txt   +2 -0 ++"), "{stat_text}");
    assert!(stat_text.contains("M keep.txt    +1 -1 +-"), "{stat_text}");
    assert!(stat_text.contains("D remove.txt  +0 -1 -"), "{stat_text}");
    assert!(
        stat_text.contains("3 files changed, 3 insertions(+), 2 deletions(-)"),
        "{stat_text}"
    );

    // Verify strict read-only invariant: `.ord/` is byte-for-byte unchanged.
    let ord_after = snapshot_dir_bytes(&ord.work().join(".ord"));
    assert_eq!(
        ord_before, ord_after,
        ".ord/ must not be mutated by ord diff"
    );
}

#[test]
fn diff_revisions_range_context_and_pathspecs() {
    let ord = OrdHarness::shared("diff-rev-range-paths");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::create_dir_all(ord.work().join("src")).unwrap();
    fs::write(
        ord.work().join("src/lib.rs"),
        b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n",
    )
    .unwrap();
    fs::write(ord.work().join("README.md"), b"hello\n").unwrap();
    let s1 = ord.run_in_process(["save", "-m", "rev1"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    fs::write(
        ord.work().join("src/lib.rs"),
        b"l1\nl2\nl3\nl4\nl5 changed\nl6\nl7\nl8\n",
    )
    .unwrap();
    fs::write(ord.work().join("README.md"), b"hello world\n").unwrap();
    let s2 = ord.run_in_process(["save", "-m", "rev2"]);
    assert_eq!(s2.status.code(), Some(0), "{}", stderr(&s2));

    // -r @- compares rev2 against rev1.
    let rev_diff = ord.run_in_process(["diff", "-r", "@-"]);
    assert_eq!(rev_diff.status.code(), Some(0), "{}", stderr(&rev_diff));
    let rev_text = stdout(&rev_diff);
    assert!(
        rev_text.contains("diff --ord a/README.md b/README.md"),
        "{rev_text}"
    );
    assert!(
        rev_text.contains("diff --ord a/src/lib.rs b/src/lib.rs"),
        "{rev_text}"
    );
    assert!(rev_text.contains("-l5"), "{rev_text}");
    assert!(rev_text.contains("+l5 changed"), "{rev_text}");
    // Default context = 3 includes l2..l4 and l6..l8.
    assert!(rev_text.contains(" l2"), "{rev_text}");
    assert!(rev_text.contains(" l8"), "{rev_text}");

    // -U 0 omits unchanged context lines.
    let zero_ctx = ord.run_in_process(["diff", "-r", "@-", "-U", "0", "src/lib.rs"]);
    assert_eq!(zero_ctx.status.code(), Some(0), "{}", stderr(&zero_ctx));
    let zero_text = stdout(&zero_ctx);
    assert!(!zero_text.contains("README.md"), "{zero_text}");
    assert!(!zero_text.contains(" l4"), "{zero_text}");
    assert!(!zero_text.contains(" l6"), "{zero_text}");
    assert!(zero_text.contains("-l5"), "{zero_text}");
    assert!(zero_text.contains("+l5 changed"), "{zero_text}");

    // --from @-- --to @- compares rev1 to rev2, filtered by directory `src`.
    let range_diff = ord.run_in_process(["diff", "--from", "@--", "--to", "@-", "src"]);
    assert_eq!(range_diff.status.code(), Some(0), "{}", stderr(&range_diff));
    let range_text = stdout(&range_diff);
    assert!(range_text.contains("src/lib.rs"), "{range_text}");
    assert!(!range_text.contains("README.md"), "{range_text}");

    // Relative path from a subdirectory via -C.
    let sub_diff = ord.run_in_process([
        "-C",
        ord.work().join("src").to_str().unwrap(),
        "diff",
        "-r",
        "@-",
        "lib.rs",
    ]);
    assert_eq!(sub_diff.status.code(), Some(0), "{}", stderr(&sub_diff));
    assert!(stdout(&sub_diff).contains("src/lib.rs"));
    assert!(!stdout(&sub_diff).contains("README.md"));

    // Unmatched path exits 0 with empty output.
    let unmatched = ord.run_in_process(["diff", "-r", "@-", "nonexistent.txt"]);
    assert_eq!(unmatched.status.code(), Some(0), "{}", stderr(&unmatched));
    assert!(stdout(&unmatched).is_empty());

    // Mutual exclusion between -r and --from / --to.
    let conflict = ord.run_in_process(["diff", "-r", "@-", "--from", "@--"]);
    assert_eq!(conflict.status.code(), Some(2));
}

#[test]
fn diff_json_envelope_and_parentless_root() {
    let ord = OrdHarness::shared("diff-json-root");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Before first save, `@` has no parent: `from` must be null.
    fs::write(ord.work().join("first.txt"), b"hello\n").unwrap();
    let root_json = ord.run_in_process(["diff", "--json"]);
    assert_eq!(root_json.status.code(), Some(0), "{}", stderr(&root_json));
    assert!(!root_json.stdout.contains(&0x1b));
    let body = stdout(&root_json);
    assert!(body.contains("\"schema\":\"ordinality.cli.v1\""), "{body}");
    assert!(body.contains("\"command\":\"diff\""), "{body}");
    assert!(body.contains("\"ok\":true"), "{body}");
    assert!(body.contains("\"from\":null"), "{body}");
    assert!(body.contains("\"to\":\"sha384:"), "{body}");
    assert!(body.contains("\"path\":\"first.txt\""), "{body}");
    assert!(body.contains("\"change\":\"added\""), "{body}");
    assert!(
        body.contains("\"patch\":\"diff --ord a/first.txt"),
        "{body}"
    );
    assert!(
        body.contains("\"summary\":{\"files\":1,\"insertions\":1,\"deletions\":0}"),
        "{body}"
    );

    // `--stat --json` omits per-file `patch` field.
    let stat_json = ord.run_in_process(["diff", "--stat", "--json"]);
    assert_eq!(stat_json.status.code(), Some(0), "{}", stderr(&stat_json));
    let stat_body = stdout(&stat_json);
    assert!(!stat_body.contains("\"patch\":"), "{stat_body}");
    assert!(stat_body.contains("\"files\":1"), "{stat_body}");

    // Unknown revision with `--json` emits JSON error envelope on stderr.
    let bad = ord.run_in_process(["diff", "-r", "does-not-exist", "--json"]);
    assert_eq!(bad.status.code(), Some(1));
    let err = stderr(&bad);
    assert!(err.contains("\"schema\":\"ordinality.cli.v1\""), "{err}");
    assert!(err.contains("\"command\":\"diff\""), "{err}");
    assert!(err.contains("\"ok\":false"), "{err}");
}

#[test]
fn diff_handles_binary_modes_conflicts_and_escape_sequences() {
    let mut b = Built::new_default("diff-special-entries");

    let bin_before = b.blob(b"\x00\x01\x02binary-old\xff");
    let bin_after = b.blob(b"\x00\x01\x02binary-new\xfe");
    let script = b.blob(b"#!/bin/sh\necho hi\n");
    let ansi_before = b.blob(b"clean line\n");
    let ansi_after = b.blob(b"clean line\n\x1b[31minjected\x1b[0m\n");
    let normal = b.blob(b"base\n");

    let left = b.blob(b"left\n");
    let right = b.blob(b"right\n");
    let conflict_id = b.put(&Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, normal.clone()),
        current: ConflictSide::entry(EntryKind::File, left),
        other: ConflictSide::entry(EntryKind::File, right),
    });

    let t1 = b.tree(&[
        (b"ansi.txt", EntryKind::File, &ansi_before),
        (b"blob.bin", EntryKind::File, &bin_before),
        (b"conf.txt", EntryKind::File, &normal),
        (b"run.sh", EntryKind::File, &script),
    ]);
    let r1 = b.change_with_parents(ChangeId([1; 16]), &[], &t1, b"base", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let t2 = b.tree(&[
        (b"ansi.txt", EntryKind::File, &ansi_after),
        (b"blob.bin", EntryKind::File, &bin_after),
        (b"conf.txt", EntryKind::Conflict, &conflict_id),
        (b"run.sh", EntryKind::Executable, &script),
    ]);
    let r2 = b.change_with_parents(
        ChangeId([2; 16]),
        &[&r1],
        &t2,
        b"special edits",
        1_700_000_060_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    let r2_prefix = hex::encode(r2.digest())[..12].to_owned();
    let ord = b.finish();

    // Piped/redirected plain output emits raw unified patch bytes verbatim while
    // still keeping binary files opaque and showing mode/conflict metadata.
    let plain = ord.run_in_process(["--color=never", "diff", "-r", &r2_prefix]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    let plain_text = stdout(&plain);
    assert!(
        plain_text.contains("+\x1b[31minjected\x1b[0m\n"),
        "{plain_text:?}"
    );
    assert!(
        plain_text.contains("Binary files a/blob.bin and b/blob.bin differ"),
        "{plain_text}"
    );
    assert!(
        !plain_text.contains("binary-new"),
        "raw binary bytes must not appear in output"
    );
    assert!(plain_text.contains("old mode 100644"), "{plain_text}");
    assert!(plain_text.contains("new mode 100755"), "{plain_text}");
    assert!(
        plain_text.contains("conflict entry: file -> conflict"),
        "{plain_text}"
    );

    // Colored output enters TerminalSanitized mode, neutralizing untrusted ESC
    // sequences in hunk lines before applying semantic ANSI SGR styling.
    let colored = ord.run_in_process(["--color=always", "diff", "-r", &r2_prefix]);
    assert_eq!(colored.status.code(), Some(0), "{}", stderr(&colored));
    assert!(colored.stdout.contains(&0x1b));
    let stripped = strip_ansi(&stdout(&colored));
    assert!(
        stripped.contains("+\\x1b[31minjected\\x1b[0m"),
        "{stripped}"
    );
    assert!(
        !stripped.contains('\x1b'),
        "raw ESC leaked after stripping SGR: {stripped:?}"
    );

    // Stat output flags binary, mode change, and conflict.
    let stat = ord.run_in_process(["--color=never", "diff", "--stat", "-r", &r2_prefix]);
    assert_eq!(stat.status.code(), Some(0), "{}", stderr(&stat));
    let stat_text = stdout(&stat);
    assert!(stat_text.contains("M ansi.txt  +1 -0 +"), "{stat_text}");
    assert!(stat_text.contains("M blob.bin  [binary]"), "{stat_text}");
    assert!(stat_text.contains("M conf.txt  [conflict]"), "{stat_text}");
    assert!(
        stat_text.contains("M run.sh    +0 -0 [mode 100644 -> 100755]"),
        "{stat_text}"
    );

    // JSON output has zero raw 0x1b bytes.
    let json_out = ord.run_in_process(["diff", "--json", "-r", &r2_prefix]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    assert!(!json_out.stdout.contains(&0x1b));
}

#[test]
fn diff_colocated_git_repo_is_read_only() {
    let ord = OrdHarness::shared("diff-colocated-readonly");
    let init = ord.run_in_process(["init"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("app.txt"), b"v1\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::write(ord.work().join("app.txt"), b"v1\nv2\n").unwrap();
    let ord_before = snapshot_dir_bytes(&ord.work().join(".ord"));
    let git_before = snapshot_dir_bytes(&ord.work().join(".git"));

    let diff = ord.run_in_process(["diff"]);
    assert_eq!(diff.status.code(), Some(0), "{}", stderr(&diff));
    let text = stdout(&diff);
    assert!(text.contains("diff --ord a/app.txt b/app.txt"), "{text}");
    assert!(text.contains("+v2"), "{text}");

    assert_eq!(
        ord_before,
        snapshot_dir_bytes(&ord.work().join(".ord")),
        ".ord/ must not be mutated by ord diff"
    );
    assert_eq!(
        git_before,
        snapshot_dir_bytes(&ord.work().join(".git")),
        ".git/ must not be mutated by ord diff"
    );
}

#[cfg(unix)]
#[test]
fn diff_handles_symlinks() {
    use std::os::unix::fs::symlink;

    let ord = OrdHarness::shared("diff-symlinks");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("target.txt"), b"v1\n").unwrap();
    symlink("target.txt", ord.work().join("link")).unwrap();
    let s1 = ord.run_in_process(["save", "-m", "add symlink"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    // Change symlink target in working copy.
    fs::remove_file(ord.work().join("link")).unwrap();
    symlink("other.txt", ord.work().join("link")).unwrap();

    let diff = ord.run_in_process(["diff"]);
    assert_eq!(diff.status.code(), Some(0), "{}", stderr(&diff));
    let text = stdout(&diff);
    assert!(
        text.contains("symlink changed: target.txt -> other.txt"),
        "{text}"
    );

    let stat = ord.run_in_process(["diff", "--stat"]);
    assert_eq!(stat.status.code(), Some(0), "{}", stderr(&stat));
    assert!(stdout(&stat).contains("M link  [symlink]"));
}

#[test]
fn diff_cannot_be_shadowed_by_user_alias() {
    let ord = OrdHarness::shared("diff-builtin-alias");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let set_alias = ord.run_in_process(["config", "set", "alias.diff", "status"]);
    assert_ne!(set_alias.status.code(), Some(0));
    let set_show_alias = ord.run(["config", "set", "alias.show", "status"]);
    assert_ne!(set_show_alias.status.code(), Some(0));
}

#[test]
fn show_displays_metadata_provenance_and_diff_options() {
    let ord = OrdHarness::new("show-e2e");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("alpha.txt"), b"hello old world\nline2\n").unwrap();
    fs::write(ord.work().join("beta.txt"), b"beta1\n").unwrap();
    let s1 = ord.run(["save", "-m", "first commit"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    fs::write(ord.work().join("alpha.txt"), b"hello new world\nline2\n").unwrap();
    fs::write(ord.work().join("beta.txt"), b"beta1\nbeta2\n").unwrap();
    let s2 = ord.run(["save", "-m", "second commit"]);
    assert_eq!(s2.status.code(), Some(0), "{}", stderr(&s2));

    // Unsaved working-copy edit visible on default `ord show` (`@`).
    fs::write(ord.work().join("alpha.txt"), b"hello latest world\nline2\n").unwrap();
    let ord_before = snapshot_dir_bytes(&ord.work().join(".ord"));

    let show_wc = ord.run(["--color=never", "show"]);
    assert_eq!(show_wc.status.code(), Some(0), "{}", stderr(&show_wc));
    let wc_text = stdout(&show_wc);
    assert!(wc_text.contains("Change:"), "{wc_text}");
    assert!(wc_text.contains("Revision:"), "{wc_text}");
    assert!(wc_text.contains("Signer:"), "{wc_text}");
    assert!(
        wc_text.contains("diff --ord a/alpha.txt b/alpha.txt"),
        "{wc_text}"
    );
    assert!(wc_text.contains("+hello latest world"), "{wc_text}");

    // `ord show @-` shows the saved commit with description, stat, word-diff, and path filter.
    let show_prev = ord.run(["--color=never", "show", "@-", "--word-diff", "alpha.txt"]);
    assert_eq!(show_prev.status.code(), Some(0), "{}", stderr(&show_prev));
    let prev_text = stdout(&show_prev);
    assert!(prev_text.contains("second commit"), "{prev_text}");
    assert!(prev_text.contains("[-old-]{+new+}"), "{prev_text}");
    assert!(!prev_text.contains("beta.txt"), "{prev_text}");

    // `ord show @- --stat` omits full patch body.
    let show_stat = ord.run(["--color=never", "show", "@-", "--stat"]);
    assert_eq!(show_stat.status.code(), Some(0), "{}", stderr(&show_stat));
    let stat_text = stdout(&show_stat);
    assert!(stat_text.contains("M alpha.txt"), "{stat_text}");
    assert!(stat_text.contains("M beta.txt"), "{stat_text}");
    assert!(!stat_text.contains("diff --ord"), "{stat_text}");

    // `ord show @- --json` emits valid CLI v1 envelope.
    let show_json = ord.run(["show", "@-", "--json"]);
    assert_eq!(show_json.status.code(), Some(0), "{}", stderr(&show_json));
    let json_text = stdout(&show_json);
    assert!(json_text.contains("\"command\":\"show\""), "{json_text}");
    assert!(
        json_text.contains("\"description\":\"second commit\""),
        "{json_text}"
    );
    assert!(json_text.contains("\"signer\":"), "{json_text}");
    assert!(json_text.contains("\"files\":["), "{json_text}");

    // Read-only guarantee: `.ord/` was not mutated.
    assert_eq!(
        ord_before,
        snapshot_dir_bytes(&ord.work().join(".ord")),
        ".ord/ must not be mutated by ord show"
    );
}

#[test]
fn diff_word_diff_renames_and_copies() {
    let ord = OrdHarness::new("diff-word-rename-copy");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let base_body = b"line one\nline two\nline three\nline four\nline five\n";
    let keep_body = b"keep alpha\nkeep beta\nkeep gamma\n";
    fs::write(ord.work().join("orig.txt"), base_body).unwrap();
    fs::write(ord.work().join("keep.txt"), keep_body).unwrap();
    let s1 = ord.run(["save", "-m", "base"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    // Rename orig.txt -> moved.txt with a small edit, and copy keep.txt -> cloned.txt.
    fs::remove_file(ord.work().join("orig.txt")).unwrap();
    fs::write(
        ord.work().join("moved.txt"),
        b"line one\nline TWO\nline three\nline four\nline five\n",
    )
    .unwrap();
    fs::write(ord.work().join("cloned.txt"), keep_body).unwrap();

    // Word diff on a modified file.
    let wd = ord.run(["--color=never", "diff", "-M", "--word-diff"]);
    assert_eq!(wd.status.code(), Some(0), "{}", stderr(&wd));
    let wd_text = stdout(&wd);
    assert!(wd_text.contains("rename from orig.txt"), "{wd_text}");
    assert!(wd_text.contains("rename to moved.txt"), "{wd_text}");
    assert!(wd_text.contains("similarity index "), "{wd_text}");
    assert!(wd_text.contains("[-two-]{+TWO+}"), "{wd_text}");

    // Copy detection with `-c` / `--find-copies`.
    let cp = ord.run(["--color=never", "diff", "-M", "--find-copies"]);
    assert_eq!(cp.status.code(), Some(0), "{}", stderr(&cp));
    let cp_text = stdout(&cp);
    assert!(cp_text.contains("copy from keep.txt"), "{cp_text}");
    assert!(cp_text.contains("copy to cloned.txt"), "{cp_text}");
    assert!(cp_text.contains("similarity index 100%"), "{cp_text}");

    // JSON output includes `old_path` and `similarity` for renamed/copied entries.
    let js = ord.run(["diff", "-M", "-c", "--json"]);
    assert_eq!(js.status.code(), Some(0), "{}", stderr(&js));
    let js_text = stdout(&js);
    assert!(js_text.contains("\"change\":\"renamed\""), "{js_text}");
    assert!(js_text.contains("\"old_path\":\"orig.txt\""), "{js_text}");
    assert!(js_text.contains("\"change\":\"copied\""), "{js_text}");
    assert!(js_text.contains("\"old_path\":\"keep.txt\""), "{js_text}");
}

#[cfg(unix)]
#[test]
fn diff_external_tool_creates_private_temp_files_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::new("diff-ext-tool");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("notes.txt"), b"before\n").unwrap();
    let s1 = ord.run(["save", "-m", "v1"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));
    fs::write(ord.work().join("notes.txt"), b"after\n").unwrap();

    // Fake difftool script that records dir/file permissions, paths, and contents.
    let report_path = ord.dir().join("difftool-report.txt");
    let script_path = ord.dir().join("fake-difftool.sh");
    let script = format!(
        "#!/bin/sh\nset -eu\nmode_of() {{\n  stat -c '%a' \"$1\" 2>/dev/null || stat -f '%Lp' \"$1\"\n}}\nLEFT=\"$1\"\nRIGHT=\"$2\"\nDIR=\"$(dirname \"$LEFT\")\"\nDIR_MODE=\"$(mode_of \"$DIR\")\"\nLEFT_MODE=\"$(mode_of \"$LEFT\")\"\nRIGHT_MODE=\"$(mode_of \"$RIGHT\")\"\n{{\n  echo \"DIR=$DIR\"\n  echo \"DIR_MODE=$DIR_MODE\"\n  echo \"LEFT_MODE=$LEFT_MODE\"\n  echo \"RIGHT_MODE=$RIGHT_MODE\"\n  echo \"LEFT_CONTENT=$(cat \"$LEFT\")\"\n  echo \"RIGHT_CONTENT=$(cat \"$RIGHT\")\"\n}} > \"{}\"\n",
        report_path.display()
    );
    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let tool_spec = format!("{} $LOCAL $REMOTE", script_path.display());
    let out = ord.run(["diff", "--tool", &tool_spec]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let report = fs::read_to_string(&report_path).unwrap();
    assert!(report.contains("DIR_MODE=700"), "{report}");
    assert!(report.contains("LEFT_MODE=600"), "{report}");
    assert!(report.contains("RIGHT_MODE=600"), "{report}");
    assert!(report.contains("LEFT_CONTENT=before"), "{report}");
    assert!(report.contains("RIGHT_CONTENT=after"), "{report}");

    // Verify temp directory was cleaned up after tool exited.
    let temp_dir_line = report
        .lines()
        .find_map(|l| l.strip_prefix("DIR="))
        .expect("DIR= line");
    assert!(
        !std::path::Path::new(temp_dir_line).exists(),
        "temp dir {temp_dir_line} should have been cleaned up"
    );

    // Verify `$ORD_DIFFTOOL` env var works when `--tool` is not explicitly passed.
    fs::remove_file(&report_path).unwrap();
    let env_out = ord
        .command(["diff"])
        .env("ORD_DIFFTOOL", &tool_spec)
        .output()
        .unwrap();
    assert_eq!(env_out.status.code(), Some(0), "{}", stderr(&env_out));
    let env_report = fs::read_to_string(&report_path).unwrap();
    assert!(env_report.contains("LEFT_CONTENT=before"), "{env_report}");
    assert!(env_report.contains("RIGHT_CONTENT=after"), "{env_report}");
}

#[test]
fn diff_name_only_name_status_and_mutual_exclusion() {
    let ord = OrdHarness::new("diff-summary-modes");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("keep.txt"), b"one\n").unwrap();
    fs::write(ord.work().join("drop.txt"), b"gone\n").unwrap();
    let save = ord.run(["save", "-m", "base"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::write(ord.work().join("keep.txt"), b"two\n").unwrap();
    fs::remove_file(ord.work().join("drop.txt")).unwrap();
    fs::write(ord.work().join("add.txt"), b"new\n").unwrap();

    // --name-only lists escaped paths without patches.
    let name_only = ord.run(["diff", "--name-only"]);
    assert_eq!(name_only.status.code(), Some(0), "{}", stderr(&name_only));
    assert_eq!(stdout(&name_only), "add.txt\ndrop.txt\nkeep.txt\n");
    assert!(!name_only.stdout.contains(&0x1b));

    // --name-status lists status codes and paths, with color parity.
    let name_status_plain = ord.run(["--color=never", "diff", "--name-status"]);
    assert_eq!(
        name_status_plain.status.code(),
        Some(0),
        "{}",
        stderr(&name_status_plain)
    );
    let plain_text = stdout(&name_status_plain);
    assert_eq!(plain_text, "A add.txt\nD drop.txt\nM keep.txt\n");

    let name_status_colored = ord.run(["--color=always", "diff", "--name-status"]);
    assert_eq!(
        name_status_colored.status.code(),
        Some(0),
        "{}",
        stderr(&name_status_colored)
    );
    assert!(name_status_colored.stdout.contains(&0x1b));
    assert_eq!(strip_ansi(&stdout(&name_status_colored)), plain_text);

    // --json with summary modes keeps schema intact and omits `patch`.
    for flag in ["--name-only", "--name-status"] {
        let json_out = ord.run(["diff", flag, "--json"]);
        assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
        let body = stdout(&json_out);
        assert!(body.contains("\"command\":\"diff\""), "{body}");
        assert!(!body.contains("\"patch\":"), "{body}");
        assert!(body.contains("\"files\":3"), "{body}");
    }

    // Mutual exclusion among --stat, --name-only, and --name-status.
    for pair in [
        ["diff", "--stat", "--name-only"],
        ["diff", "--stat", "--name-status"],
        ["diff", "--name-only", "--name-status"],
    ] {
        let conflict = ord.run(pair);
        assert_eq!(conflict.status.code(), Some(2), "{pair:?}");
    }
}

#[test]
fn diff_intraline_hunk_context_no_color_and_apply_roundtrip() {
    let ord = OrdHarness::new("diff-intraline-apply");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let v1 = "\
pub fn calculate(input: i32) -> i32 {
    let step1 = input + 1;
    let step2 = step1 * 2;
    let step3 = step2 + 3;
    let step4 = step3 + 4;
    let total = step4 + 10;
    total
}
";
    let v2 = "\
pub fn calculate(input: i32) -> i32 {
    let step1 = input + 1;
    let step2 = step1 * 2;
    let step3 = step2 + 3;
    let step4 = step3 + 4;
    let total = step4 + 99;
    total
}
";
    fs::write(ord.work().join("calc.rs"), v1).unwrap();
    let s1 = ord.run(["save", "-m", "v1"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    fs::write(ord.work().join("calc.rs"), v2).unwrap();

    // Plain output includes enclosing hunk context and zero ANSI bytes.
    let plain = ord.run(["diff", "-U", "1"]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    assert!(!plain.stdout.contains(&0x1b));
    let plain_text = stdout(&plain);
    assert!(
        plain_text.contains("@@ -5,3 +5,3 @@ pub fn calculate(input: i32) -> i32 {"),
        "{plain_text}"
    );

    // NO_COLOR=1 keeps diff plain even with CLICOLOR_FORCE=1.
    let no_color = ord
        .command_in(&ord.work(), ["diff", "-U", "1"])
        .env("NO_COLOR", "1")
        .env("CLICOLOR_FORCE", "1")
        .output()
        .unwrap();
    assert_eq!(no_color.status.code(), Some(0), "{}", stderr(&no_color));
    assert!(!no_color.stdout.contains(&0x1b));
    assert_eq!(stdout(&no_color), plain_text);

    // TERM=dumb also keeps diff plain even with CLICOLOR_FORCE=1.
    let dumb_term = ord
        .command_in(&ord.work(), ["diff", "-U", "1"])
        .env("TERM", "dumb")
        .env("CLICOLOR_FORCE", "1")
        .output()
        .unwrap();
    assert_eq!(dumb_term.status.code(), Some(0), "{}", stderr(&dumb_term));
    assert!(!dumb_term.stdout.contains(&0x1b));
    assert_eq!(stdout(&dumb_term), plain_text);

    // Colored output highlights only the changed tokens and strips back to plain.
    let colored = ord.run(["--color=always", "diff", "-U", "1"]);
    assert_eq!(colored.status.code(), Some(0), "{}", stderr(&colored));
    let colored_text = stdout(&colored);
    assert!(
        colored_text.contains("\x1b[1;7;31m10\x1b[0m"),
        "{colored_text}"
    );
    assert!(
        colored_text.contains("\x1b[1;7;32m99\x1b[0m"),
        "{colored_text}"
    );
    assert_eq!(strip_ansi(&colored_text), plain_text);

    // Save the patch, restore calc.rs to v1, and apply the patch via `ord apply`.
    let patch_path = ord.work().join("calc.patch");
    fs::write(&patch_path, &plain.stdout).unwrap();
    fs::write(ord.work().join("calc.rs"), v1).unwrap();

    let applied = ord.run(["apply", patch_path.to_str().unwrap()]);
    assert_eq!(applied.status.code(), Some(0), "{}", stderr(&applied));
    assert_eq!(fs::read_to_string(ord.work().join("calc.rs")).unwrap(), v2);
}

#[test]
fn diff_historical_at_revsets_scoped_wc_and_renames() {
    let ord = OrdHarness::new("diff-lazy-scan-scoped");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::create_dir_all(ord.work().join("a")).unwrap();
    fs::create_dir_all(ord.work().join("b")).unwrap();
    fs::write(ord.work().join("a/file.txt"), b"v1\n").unwrap();
    fs::write(ord.work().join("b/other.txt"), b"b1\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "c1"]).status.code(), Some(0));

    fs::write(ord.work().join("a/file.txt"), b"v2\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "c2"]).status.code(), Some(0));

    fs::write(ord.work().join("a/file.txt"), b"v3\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "c3"]).status.code(), Some(0));

    fs::write(ord.work().join("b/other.txt"), b"b2\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "c4"]).status.code(), Some(0));

    // Create unsaved working-copy edits in both directories.
    fs::write(ord.work().join("a/file.txt"), b"unsaved-a\n").unwrap();
    fs::write(ord.work().join("b/other.txt"), b"unsaved-b\n").unwrap();

    // Historical `-r @~1` shows c4 (`b1 -> b2`) without seeing unsaved WC edits.
    let hist_single = ord.run(["diff", "-r", "@~1"]);
    assert_eq!(
        hist_single.status.code(),
        Some(0),
        "{}",
        stderr(&hist_single)
    );
    let hist_single_out = stdout(&hist_single);
    assert!(hist_single_out.contains("-b1\n+b2\n"), "{hist_single_out}");
    assert!(!hist_single_out.contains("unsaved"), "{hist_single_out}");

    // Historical `--from @~3 --to @~1` shows c2 -> c4 (`v2 -> v3` and `b1 -> b2`).
    let hist_range = ord.run(["diff", "--from", "@~3", "--to", "@~1"]);
    assert_eq!(hist_range.status.code(), Some(0), "{}", stderr(&hist_range));
    let hist_range_out = stdout(&hist_range);
    assert!(hist_range_out.contains("-v2\n+v3\n"), "{hist_range_out}");
    assert!(hist_range_out.contains("-b1\n+b2\n"), "{hist_range_out}");
    assert!(!hist_range_out.contains("unsaved"), "{hist_range_out}");

    // Single-path working-copy diff shows only `a/file.txt` live edit.
    let scoped = ord.run(["diff", "a/file.txt"]);
    assert_eq!(scoped.status.code(), Some(0), "{}", stderr(&scoped));
    let scoped_out = stdout(&scoped);
    assert!(scoped_out.contains("-v3\n+unsaved-a\n"), "{scoped_out}");
    assert!(!scoped_out.contains("b/other.txt"), "{scoped_out}");

    // `--name-only` and `--name-status` on working copy match expected output.
    let name_only = ord.run(["diff", "--name-only"]);
    assert_eq!(name_only.status.code(), Some(0), "{}", stderr(&name_only));
    assert_eq!(stdout(&name_only), "a/file.txt\nb/other.txt\n");

    let name_status = ord.run(["--color=never", "diff", "--name-status"]);
    assert_eq!(
        name_status.status.code(),
        Some(0),
        "{}",
        stderr(&name_status)
    );
    assert_eq!(stdout(&name_status), "M a/file.txt\nM b/other.txt\n");

    // `--json` with `--name-only` preserves `binary`, `insertions`, `deletions`, and `summary`.
    let json_name_only = ord.run(["diff", "--name-only", "--json"]);
    assert_eq!(
        json_name_only.status.code(),
        Some(0),
        "{}",
        stderr(&json_name_only)
    );
    let json_body = stdout(&json_name_only);
    assert!(json_body.contains("\"binary\":false"), "{json_body}");
    assert!(json_body.contains("\"insertions\":1"), "{json_body}");
    assert!(json_body.contains("\"deletions\":1"), "{json_body}");
    assert!(json_body.contains("\"files\":2"), "{json_body}");
    assert!(!json_body.contains("\"patch\":"), "{json_body}");

    // Cross-directory rename with `-M` still works when path-filtered.
    let rename_content = "line1\nline2\nline3\nline4\n";
    fs::write(ord.work().join("a/move_me.txt"), rename_content).unwrap();
    assert_eq!(ord.run(["save", "-m", "add-move"]).status.code(), Some(0));
    fs::remove_file(ord.work().join("a/move_me.txt")).unwrap();
    fs::write(ord.work().join("b/moved.txt"), rename_content).unwrap();

    let rename_ns = ord.run(["--color=never", "diff", "-M", "--name-status"]);
    assert_eq!(rename_ns.status.code(), Some(0), "{}", stderr(&rename_ns));
    assert_eq!(stdout(&rename_ns), "R a/move_me.txt -> b/moved.txt\n");

    // Copy detection with `-c` works with `--name-status`.
    fs::write(ord.work().join("a/move_me.txt"), rename_content).unwrap();
    let copy_ns = ord.run(["--color=never", "diff", "-c", "--name-status"]);
    assert_eq!(copy_ns.status.code(), Some(0), "{}", stderr(&copy_ns));
    assert_eq!(stdout(&copy_ns), "C a/move_me.txt -> b/moved.txt\n");
}

#[test]
fn diff_and_show_emit_raw_when_piped_and_sanitize_for_color_tty_and_pager() {
    let mut b = Built::new_default("diff-show-render-mode");
    let before = b.blob(b"\tctx\\dir\r\nold\\line\r\n");
    let after = b.blob("\tctx\\dir\r\n\x1b[31minj\x1b[0m\u{202e}\\new\r\n".as_bytes());

    let t1 = b.tree(&[(b"win.txt", EntryKind::File, &before)]);
    let r1 = b.change_with_parents(ChangeId([1; 16]), &[], &t1, b"base", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let t2 = b.tree(&[(b"win.txt", EntryKind::File, &after)]);
    let r2 = b.change_with_parents(
        ChangeId([2; 16]),
        &[&r1],
        &t2,
        b"hostile crlf",
        1_700_000_060_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    let r2_prefix = hex::encode(r2.digest())[..12].to_owned();
    let ord = b.finish();

    // Piped/redirected `ord diff` and `ord show` emit raw verbatim patch bytes.
    for args in [
        vec!["--color=never", "diff", "-r", &r2_prefix],
        vec!["--color=never", "show", &r2_prefix],
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let text = stdout(&out);
        assert!(text.contains(" \tctx\\dir\r\n"), "{text:?}");
        assert!(text.contains("-old\\line\r\n"), "{text:?}");
        assert!(
            text.contains("+\x1b[31minj\x1b[0m\u{202e}\\new\r\n"),
            "{text:?}"
        );
    }

    // Forced color (`--color=always`) sanitizes hunk lines in both `diff` and `show`.
    for args in [
        vec!["--color=always", "diff", "-r", &r2_prefix],
        vec!["--color=always", "show", &r2_prefix],
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let stripped = strip_ansi(&stdout(&out));
        assert!(!stripped.contains('\x1b'), "{stripped:?}");
        assert!(!stripped.contains('\r'), "{stripped:?}");
        assert!(!stripped.contains('\u{202e}'), "{stripped:?}");
        assert!(stripped.contains(" \tctx\\\\dir\\x0d\n"), "{stripped:?}");
        assert!(stripped.contains("-old\\\\line\\x0d\n"), "{stripped:?}");
        assert!(
            stripped.contains("+\\x1b[31minj\\x1b[0m\\xe2\\x80\\xae\\\\new\\x0d\n"),
            "{stripped:?}"
        );
    }

    // Real PTY and pager invocations sanitize even with `--color=never`.
    #[cfg(unix)]
    {
        let base = ord.command(["--version"]);
        let bin = base.get_program().to_os_string();
        let base_envs: Vec<_> = base
            .get_envs()
            .map(|(k, v)| (k.to_os_string(), v.map(std::ffi::OsStr::to_os_string)))
            .collect();
        let py = r#"
import os, pty, select, subprocess, sys
master, slave = pty.openpty()
proc = subprocess.Popen(sys.argv[1:], stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)
buf = bytearray()
while True:
    r, _, _ = select.select([master], [], [], 5.0)
    if not r:
        break
    try:
        chunk = os.read(master, 4096)
    except OSError:
        break
    if not chunk:
        break
    buf.extend(chunk)
os.close(master)
rc = proc.wait(timeout=10)
sys.stdout.buffer.write(buf)
sys.exit(rc)
"#;
        for (pager_env, extra_args) in [
            (
                None,
                vec!["--no-pager", "--color=never", "diff", "-r", &r2_prefix],
            ),
            (Some("cat"), vec!["--color=never", "diff", "-r", &r2_prefix]),
            (
                None,
                vec!["--no-pager", "--color=never", "show", &r2_prefix],
            ),
            (Some("cat"), vec!["--color=never", "show", &r2_prefix]),
        ] {
            let mut cmd = std::process::Command::new("python3");
            cmd.arg("-c").arg(py).arg(&bin).args(&extra_args);
            cmd.current_dir(ord.work());
            for (k, v) in &base_envs {
                if let Some(val) = v {
                    cmd.env(k, val);
                } else {
                    cmd.env_remove(k);
                }
            }
            if let Some(p) = pager_env {
                cmd.env("ORD_PAGER", p);
            } else {
                cmd.env_remove("ORD_PAGER");
            }
            let out = cmd.output().unwrap();
            assert_eq!(
                out.status.code(),
                Some(0),
                "pty run failed: {}",
                String::from_utf8_lossy(&out.stdout)
            );
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                !text.contains('\x1b'),
                "raw ESC leaked on PTY/pager for {extra_args:?}: {text:?}"
            );
            assert!(
                !text.contains('\u{202e}'),
                "raw bidi leaked on PTY/pager for {extra_args:?}: {text:?}"
            );
            assert!(
                text.contains("+\\x1b[31minj\\x1b[0m\\xe2\\x80\\xae\\\\new\\x0d"),
                "expected sanitized hunk on PTY/pager for {extra_args:?}: {text:?}"
            );
        }
    }
}
