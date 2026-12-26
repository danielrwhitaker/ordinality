//! Integration tests for inline unified patches (`-p`/`--patch`) and colored
//! `--stat` output across `ord log`, `ord evolog`, `ord op show`, and `ord op diff`.

use std::fs;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::OrdHarness;

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn ok(out: std::process::Output, context: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{context} failed:\nstdout:\n{}\nstderr:\n{}",
        stdout(&out),
        stderr(&out),
    );
    stdout(&out)
}

#[test]
fn log_patch_and_colored_stat_cover_graph_flat_root_binary_filter_and_exports() {
    let ord = OrdHarness::new("log-patch-stat");
    ok(ord.run(["init", "--no-git"]), "init");

    fs::write(ord.work().join("alpha.txt"), b"one\ntwo\n").unwrap();
    fs::write(ord.work().join("bin.dat"), [0u8, 1, 2, 3, 255]).unwrap();
    ok(ord.run(["save", "-m", "initial files"]), "save initial");

    fs::write(ord.work().join("alpha.txt"), b"one\nTWO\nthree\n").unwrap();
    fs::write(ord.work().join("beta.txt"), b"beta line\n").unwrap();
    ok(
        ord.run(["save", "-m", "edit alpha and add beta"]),
        "save edit",
    );

    // 1. `ord log -p` in graph mode prints unified diffs aligned with graph connectors.
    let log_patch = ok(ord.run(["log", "-p"]), "log -p");
    assert!(
        log_patch.contains("diff --ord a/alpha.txt b/alpha.txt"),
        "{log_patch}"
    );
    assert!(log_patch.contains("-two"), "{log_patch}");
    assert!(log_patch.contains("+TWO"), "{log_patch}");
    assert!(log_patch.contains("+three"), "{log_patch}");
    assert!(
        log_patch.contains("diff --ord a/beta.txt b/beta.txt"),
        "{log_patch}"
    );
    assert!(
        log_patch.contains("Binary files /dev/null and b/bin.dat differ"),
        "expected binary marker in log -p:\n{log_patch}"
    );
    assert!(
        !log_patch.as_bytes().contains(&0x1b),
        "non-TTY default should emit zero ESC bytes:\n{log_patch}"
    );

    // 2. `ord log -p --no-graph` indents patches cleanly.
    let log_flat = ok(ord.run(["log", "-p", "--no-graph"]), "log -p --no-graph");
    assert!(
        log_flat.contains("  diff --ord a/alpha.txt b/alpha.txt"),
        "{log_flat}"
    );
    assert!(log_flat.contains("  +TWO"), "{log_flat}");

    // 3. `ord log -p <path>` respects active path filters.
    let log_filtered = ok(ord.run(["log", "-p", "beta.txt"]), "log -p beta.txt");
    assert!(
        log_filtered.contains("diff --ord a/beta.txt b/beta.txt"),
        "{log_filtered}"
    );
    assert!(
        !log_filtered.contains("diff --ord a/alpha.txt b/alpha.txt"),
        "path filter must exclude alpha.txt:\n{log_filtered}"
    );

    // 4. `ord log --stat --color always` emits green '+' and red '-' stat bars and summary.
    let stat_colored = ok(
        ord.run(["--color", "always", "log", "--stat"]),
        "log --stat --color always",
    );
    assert!(
        stat_colored.contains("\x1b[32m+"),
        "expected green '+' stat bar:\n{stat_colored}"
    );
    assert!(
        stat_colored.contains("\x1b[31m-"),
        "expected red '-' stat bar:\n{stat_colored}"
    );
    assert!(
        stat_colored.contains("\x1b[32m3 insertions(+)\x1b[0m"),
        "expected colored insertions summary:\n{stat_colored}"
    );
    assert!(
        stat_colored.contains("\x1b[31m1 deletion(-)\x1b[0m"),
        "expected colored deletions summary:\n{stat_colored}"
    );

    // 5. `ord log --stat --color never` emits plain ASCII with zero ESC bytes.
    let stat_plain = ok(
        ord.run(["--color", "never", "log", "--stat"]),
        "log --stat --color never",
    );
    assert!(
        !stat_plain.as_bytes().contains(&0x1b),
        "expected zero ESC bytes:\n{stat_plain}"
    );
    assert!(stat_plain.contains("++"), "{stat_plain}");
    assert!(
        stat_plain.contains("3 insertions(+), 1 deletion(-)"),
        "{stat_plain}"
    );

    // 6. `ord log -p --color always` colors patch hunks.
    let patch_colored = ok(
        ord.run(["--color", "always", "log", "-p", "-n", "2"]),
        "log -p --color always",
    );
    assert!(
        patch_colored.contains("\x1b[32m+\x1b[0m\x1b[1;7;32mTWO\x1b[0m"),
        "expected green added patch line with intraline emphasis:\n{patch_colored}"
    );
    assert!(
        patch_colored.contains("\x1b[31m-\x1b[0m\x1b[1;7;31mtwo\x1b[0m"),
        "expected red deleted patch line with intraline emphasis:\n{patch_colored}"
    );

    // 7. `ord log -p --format dot` and `--format mermaid` do not inject patch text.
    let dot_out = ok(
        ord.run(["log", "-p", "--format", "dot"]),
        "log -p --format dot",
    );
    assert!(dot_out.contains("digraph"), "{dot_out}");
    assert!(!dot_out.contains("diff --ord"), "{dot_out}");

    let mermaid_out = ok(
        ord.run(["log", "-p", "--format", "mermaid"]),
        "log -p --format mermaid",
    );
    assert!(mermaid_out.contains("flowchart TD"), "{mermaid_out}");
    assert!(!mermaid_out.contains("diff --ord"), "{mermaid_out}");

    // 8. `ord log --ops -p` is rejected by clap conflicts_with.
    let conflict = ord.run(["log", "--ops", "-p"]);
    assert_ne!(conflict.status.code(), Some(0));
}

#[test]
fn evolog_stat_patch_color_binary_and_json() {
    let ord = OrdHarness::new("evolog-patch-stat");
    ok(ord.run(["init", "--no-git"]), "init");

    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok(ord.run(["save", "-m", "base"]), "save base");

    // Create a change with multiple predecessor-linked rewrites (text + binary).
    fs::write(ord.work().join("doc.txt"), b"line1\nline2\n").unwrap();
    ok(ord.run(["status"]), "snapshot 1");

    fs::write(ord.work().join("doc.txt"), b"line1\nline2-edited\nline3\n").unwrap();
    fs::write(ord.work().join("blob.bin"), [0u8, 0xff, 0x10]).unwrap();
    ok(ord.run(["save", "-m", "evolved change"]), "save evolved");

    let saved_rev = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        wc.parents[0].clone()
    };
    let rev_prefix = hex::encode(saved_rev.digest())[..12].to_owned();

    // 1. Graph mode with `--stat -p`.
    let graph_out = ok(
        ord.run(["evolog", "-r", &rev_prefix, "--stat", "-p"]),
        "evolog --stat -p",
    );
    assert!(graph_out.contains("M doc.txt   +2 -1 ++-"), "{graph_out}");
    assert!(graph_out.contains("A blob.bin  [binary]"), "{graph_out}");
    assert!(
        graph_out.contains("2 files changed, 2 insertions(+), 1 deletion(-)"),
        "{graph_out}"
    );
    assert!(
        graph_out.contains("diff --ord a/doc.txt b/doc.txt"),
        "{graph_out}"
    );
    assert!(graph_out.contains("-line2"), "{graph_out}");
    assert!(graph_out.contains("+line2-edited"), "{graph_out}");
    assert!(
        graph_out.contains("Binary files /dev/null and b/blob.bin differ"),
        "{graph_out}"
    );
    assert!(!graph_out.as_bytes().contains(&0x1b), "{graph_out}");

    // 2. `--no-graph --stat -p` with `--color always` and `--color never`.
    let colored_out = ok(
        ord.run([
            "--color",
            "always",
            "evolog",
            "-r",
            &rev_prefix,
            "--no-graph",
            "--stat",
            "-p",
        ]),
        "evolog --no-graph --stat -p --color always",
    );
    assert!(colored_out.contains("\x1b[32m+2\x1b[0m"), "{colored_out}");
    assert!(colored_out.contains("\x1b[31m-1\x1b[0m"), "{colored_out}");
    assert!(
        colored_out.contains("\x1b[32m+line2\x1b[0m\x1b[1;7;32m-edited\x1b[0m"),
        "{colored_out}"
    );

    let plain_out = ok(
        ord.run([
            "--color",
            "never",
            "evolog",
            "-r",
            &rev_prefix,
            "--no-graph",
            "--stat",
            "-p",
        ]),
        "evolog --no-graph --stat -p --color never",
    );
    assert!(!plain_out.as_bytes().contains(&0x1b), "{plain_out}");
    assert!(
        plain_out.contains("    M doc.txt   +2 -1 ++-"),
        "{plain_out}"
    );
    assert!(plain_out.contains("    +line2-edited"), "{plain_out}");

    // 3. `--stat --json` includes insertions, deletions, binary, and omits patch.
    let stat_json = ok(
        ord.run([
            "--color",
            "always",
            "evolog",
            "-r",
            &rev_prefix,
            "--stat",
            "--json",
        ]),
        "evolog --stat --json",
    );
    assert!(
        !stat_json.as_bytes().contains(&0x1b),
        "JSON must never emit ESC bytes:\n{stat_json}"
    );
    assert!(
        stat_json.contains(
            "{\"status\":\"modified\",\"path\":\"doc.txt\",\"insertions\":2,\"deletions\":1,\"binary\":false}"
        ),
        "{stat_json}"
    );
    assert!(
        stat_json.contains(
            "{\"status\":\"added\",\"path\":\"blob.bin\",\"insertions\":null,\"deletions\":null,\"binary\":true}"
        ),
        "{stat_json}"
    );
    assert!(!stat_json.contains("\"patch\":"), "{stat_json}");

    // 4. `-p --json` includes `patch` field alongside `status`, `path`, `insertions`, `deletions`, `binary`.
    let patch_json = ok(
        ord.run(["evolog", "-r", &rev_prefix, "-p", "--json"]),
        "evolog -p --json",
    );
    assert!(
        patch_json.contains("\"status\":\"modified\",\"path\":\"doc.txt\",\"insertions\":2,\"deletions\":1,\"binary\":false,\"patch\":\"diff --ord a/doc.txt b/doc.txt"),
        "{patch_json}"
    );
    assert!(
        patch_json.contains("\"status\":\"added\",\"path\":\"blob.bin\",\"insertions\":null,\"deletions\":null,\"binary\":true,\"patch\":\"diff --ord a/blob.bin b/blob.bin"),
        "{patch_json}"
    );
}

#[test]
fn op_show_and_op_diff_stat_patch_color_binary_and_json() {
    let ord = OrdHarness::new("op-patch-stat");
    ok(ord.run(["init", "--no-git"]), "init");

    fs::write(ord.work().join("notes.txt"), b"alpha\nbeta\n").unwrap();
    ok(ord.run(["save", "-m", "first"]), "save first");

    fs::write(ord.work().join("notes.txt"), b"alpha\nBETA\ngamma\n").unwrap();
    fs::write(ord.work().join("img.bin"), [0u8, 2, 4, 6]).unwrap();
    ok(ord.run(["save", "-m", "second"]), "save second");

    let (op_init, op_second_save) = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let ops = idx.ops();
        let first = hex::encode(ops[0].op_id.digest())[..12].to_owned();
        // Full-tree `save` folds the file edits directly into the `save` op.
        let save = hex::encode(ops[ops.len() - 1].op_id.digest())[..12].to_owned();
        (first, save)
    };

    // 1. `ord op show <second_save> --stat -p` (plain and colored).
    let show_plain = ok(
        ord.run(["op", "show", &op_second_save, "--stat", "-p"]),
        "op show --stat -p",
    );
    assert!(
        show_plain.contains("M notes.txt  +2 -1 ++-"),
        "{show_plain}"
    );
    assert!(show_plain.contains("A img.bin    [binary]"), "{show_plain}");
    assert!(
        show_plain.contains("2 files changed, 2 insertions(+), 1 deletion(-)"),
        "{show_plain}"
    );
    assert!(
        show_plain.contains("diff --ord a/notes.txt b/notes.txt"),
        "{show_plain}"
    );
    assert!(show_plain.contains("-beta"), "{show_plain}");
    assert!(show_plain.contains("+BETA"), "{show_plain}");
    assert!(
        show_plain.contains("Binary files /dev/null and b/img.bin differ"),
        "{show_plain}"
    );
    assert!(!show_plain.as_bytes().contains(&0x1b), "{show_plain}");

    let show_colored = ok(
        ord.run([
            "--color",
            "always",
            "op",
            "show",
            &op_second_save,
            "--stat",
            "-p",
        ]),
        "op show --stat -p --color always",
    );
    assert!(show_colored.contains("\x1b[32m+2\x1b[0m"), "{show_colored}");
    assert!(show_colored.contains("\x1b[31m-1\x1b[0m"), "{show_colored}");
    assert!(
        show_colored.contains("\x1b[32m+\x1b[0m\x1b[1;7;32mBETA\x1b[0m"),
        "{show_colored}"
    );

    // 2. `ord op show <second_save> -p --json` (uncolored, includes patch).
    let show_json = ok(
        ord.run([
            "--color",
            "always",
            "op",
            "show",
            &op_second_save,
            "-p",
            "--json",
        ]),
        "op show -p --json",
    );
    assert!(!show_json.as_bytes().contains(&0x1b), "{show_json}");
    assert!(
        show_json.contains("\"status\":\"modified\",\"path\":\"notes.txt\",\"insertions\":2,\"deletions\":1,\"binary\":false,\"patch\":\"diff --ord a/notes.txt b/notes.txt"),
        "{show_json}"
    );
    assert!(
        show_json.contains("\"status\":\"added\",\"path\":\"img.bin\",\"insertions\":null,\"deletions\":null,\"binary\":true,\"patch\":\"diff --ord a/img.bin b/img.bin"),
        "{show_json}"
    );

    // 3. `ord op diff --from <init> --to <second_save> --stat -p` (plain, colored, and JSON).
    let diff_plain = ok(
        ord.run([
            "op",
            "diff",
            "--from",
            &op_init,
            "--to",
            &op_second_save,
            "--stat",
            "-p",
        ]),
        "op diff --stat -p",
    );
    assert!(
        diff_plain.contains("A notes.txt  +3 -0 +++"),
        "{diff_plain}"
    );
    assert!(diff_plain.contains("A img.bin    [binary]"), "{diff_plain}");
    assert!(
        diff_plain.contains("2 files changed, 3 insertions(+), 0 deletions(-)"),
        "{diff_plain}"
    );
    assert!(diff_plain.contains("+gamma"), "{diff_plain}");
    assert!(!diff_plain.as_bytes().contains(&0x1b), "{diff_plain}");

    let diff_colored = ok(
        ord.run([
            "--color",
            "always",
            "op",
            "diff",
            "--from",
            &op_init,
            "--to",
            &op_second_save,
            "--stat",
            "-p",
        ]),
        "op diff --stat -p --color always",
    );
    assert!(diff_colored.contains("\x1b[32m+3\x1b[0m"), "{diff_colored}");
    assert!(
        diff_colored.contains("\x1b[32m+gamma\x1b[0m"),
        "{diff_colored}"
    );

    let diff_stat_json = ok(
        ord.run([
            "op",
            "diff",
            "--from",
            &op_init,
            "--to",
            &op_second_save,
            "--stat",
            "--json",
        ]),
        "op diff --stat --json",
    );
    assert!(
        diff_stat_json.contains(
            "{\"status\":\"added\",\"path\":\"notes.txt\",\"insertions\":3,\"deletions\":0,\"binary\":false}"
        ),
        "{diff_stat_json}"
    );
    assert!(!diff_stat_json.contains("\"patch\":"), "{diff_stat_json}");

    let diff_patch_json = ok(
        ord.run([
            "op",
            "diff",
            "--from",
            &op_init,
            "--to",
            &op_second_save,
            "-p",
            "--json",
        ]),
        "op diff -p --json",
    );
    assert!(
        diff_patch_json.contains("\"status\":\"added\",\"path\":\"notes.txt\",\"insertions\":3,\"deletions\":0,\"binary\":false,\"patch\":\"diff --ord a/notes.txt b/notes.txt"),
        "{diff_patch_json}"
    );
}
