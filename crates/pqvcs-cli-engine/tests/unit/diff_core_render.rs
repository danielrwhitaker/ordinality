use pqvcs_cli_engine::commands::diff_core::render::render_patches_styled;
use pqvcs_cli_engine::commands::diff_core::render::render_stat_entries_styled;
use pqvcs_cli_engine::commands::diff_core::render::MAX_INTRALINE_LINE_BYTES;
use pqvcs_cli_engine::commands::diff_core::render::MAX_INTRALINE_RUN_LINES;
use pqvcs_cli_engine::commands::diff_core::DiffChangeKind;
use pqvcs_cli_engine::commands::diff_core::FileDiff;
use pqvcs_cli_runtime::term::Style;
use pqvcs_kernel::history::EntryKind;
use std::fmt::Write as _;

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

fn text_file_diff(path: &[u8], patch: &str) -> FileDiff {
    FileDiff {
        path: path.to_vec(),
        old_path: None,
        similarity: None,
        change: DiffChangeKind::Modified,
        before_kind: Some(EntryKind::File),
        after_kind: Some(EntryKind::File),
        binary: false,
        insertions: Some(1),
        deletions: Some(1),
        patch: Some(patch.to_owned()),
    }
}

#[test]
fn intraline_highlights_changed_tokens_and_strips_to_plain() {
    let patch = "\
diff --ord a/lib.rs b/lib.rs
--- a/lib.rs
+++ b/lib.rs
@@ -1,3 +1,3 @@
 fn demo() {
-    let count = 10;
+    let count = 42;
 }
";
    let diffs = [text_file_diff(b"lib.rs", patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_styled(&mut plain, &diffs, Style::plain());
    render_patches_styled(&mut colored, &diffs, Style::colored());

    assert!(!plain.as_bytes().contains(&0x1b));
    assert!(colored.contains("\x1b[1;7;31m10\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[1;7;32m42\x1b[0m"), "{colored}");
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn intraline_preserves_no_newline_markers_and_escapes_ansi() {
    let text_diff = pqvcs_cli_engine::commands::file_diff::diff_text_lines(
        b"hello \x1b[31mold\x1b[0m",
        b"hello \x1b[31mnew\x1b[0m",
        pqvcs_cli_engine::commands::file_diff::DEFAULT_CONTEXT_LINES,
    );
    let patch = format!(
        "diff --ord a/msg.txt b/msg.txt\n--- a/msg.txt\n+++ b/msg.txt\n{}",
        text_diff.hunks
    );
    let diffs = [text_file_diff(b"msg.txt", &patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_styled(&mut plain, &diffs, Style::plain());
    render_patches_styled(&mut colored, &diffs, Style::colored());

    assert!(!plain.as_bytes().contains(&0x1b));
    assert!(plain.contains("-hello \\x1b[31mold\\x1b[0m\n"), "{plain}");
    assert!(colored.contains("\x1b[1;7;31m31mold\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[1;7;32m31mnew\x1b[0m"), "{colored}");
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn intraline_falls_back_on_long_lines_and_large_runs() {
    let long_a = format!("{}a", "x".repeat(MAX_INTRALINE_LINE_BYTES + 10));
    let long_b = format!("{}b", "x".repeat(MAX_INTRALINE_LINE_BYTES + 10));
    let long_patch = format!(
        "diff --ord a/long.txt b/long.txt\n--- a/long.txt\n+++ b/long.txt\n@@ -1,1 +1,1 @@\n-{long_a}\n+{long_b}\n"
    );
    let diffs = [text_file_diff(b"long.txt", &long_patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_styled(&mut plain, &diffs, Style::plain());
    render_patches_styled(&mut colored, &diffs, Style::colored());
    assert!(!colored.contains("\x1b[1;7;31m"));
    assert!(!colored.contains("\x1b[1;7;32m"));
    assert_eq!(strip_ansi(&colored), plain);

    // Large run (> 64 lines) also falls back cleanly.
    let mut big_patch = String::from(
        "diff --ord a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n@@ -1,65 +1,65 @@\n",
    );
    for i in 0..=MAX_INTRALINE_RUN_LINES {
        let _ = writeln!(big_patch, "-old line {i}");
    }
    for i in 0..=MAX_INTRALINE_RUN_LINES {
        let _ = writeln!(big_patch, "+new line {i}");
    }
    let big_diffs = [text_file_diff(b"big.txt", &big_patch)];
    let mut big_plain = String::new();
    let mut big_colored = String::new();
    render_patches_styled(&mut big_plain, &big_diffs, Style::plain());
    render_patches_styled(&mut big_colored, &big_diffs, Style::colored());
    assert!(!big_colored.contains("\x1b[1;7;31m"));
    assert!(!big_colored.contains("\x1b[1;7;32m"));
    assert_eq!(strip_ansi(&big_colored), big_plain);
}

#[test]
fn stat_entries_align_paths_and_render_colored_bars() {
    let diffs = vec![
        FileDiff {
            path: b"a.rs".to_vec(),
            old_path: None,
            similarity: None,
            change: DiffChangeKind::Added,
            before_kind: None,
            after_kind: Some(EntryKind::File),
            binary: false,
            insertions: Some(2),
            deletions: Some(0),
            patch: None,
        },
        FileDiff {
            path: b"longer/path.rs".to_vec(),
            old_path: None,
            similarity: None,
            change: DiffChangeKind::Modified,
            before_kind: Some(EntryKind::File),
            after_kind: Some(EntryKind::File),
            binary: false,
            insertions: Some(30),
            deletions: Some(10),
            patch: None,
        },
    ];

    let mut plain = String::new();
    let mut colored = String::new();
    render_stat_entries_styled(&mut plain, &diffs, "", Style::plain());
    render_stat_entries_styled(&mut colored, &diffs, "", Style::colored());

    assert_eq!(
        plain,
        "A a.rs            +2 -0 ++\nM longer/path.rs  +30 -10 +++++++++++++++-----\n"
    );
    assert!(colored.contains("\x1b[32m+++++++++++++++\x1b[0m\x1b[31m-----\x1b[0m"));
    assert_eq!(strip_ansi(&colored), plain);
}
