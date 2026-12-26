use pqvcs_cli_engine::commands::file_diff::compute_similarity;
use pqvcs_cli_engine::commands::file_diff::diff_text_lines;
use pqvcs_cli_engine::commands::file_diff::diff_text_words;
use pqvcs_cli_engine::commands::file_diff::match_lines;
use pqvcs_cli_engine::commands::file_diff::DEFAULT_CONTEXT_LINES;
use pqvcs_cli_engine::commands::file_diff::MAX_HUNK_CONTEXT_CHARS;
fn to_slices<'a>(lines: &'a [&'a str]) -> Vec<&'a [u8]> {
    lines.iter().map(|s| s.as_bytes()).collect()
}

#[test]
fn identical_slices_match_every_line() {
    let a = to_slices(&["one", "two", "three"]);
    assert_eq!(match_lines(&a, &a), vec![(0, 0), (1, 1), (2, 2)]);
}

#[test]
fn empty_slices_produce_no_matches() {
    let empty: Vec<&[u8]> = Vec::new();
    let non_empty = to_slices(&["a", "b"]);
    assert_eq!(match_lines(&empty, &empty), Vec::new());
    assert_eq!(match_lines(&empty, &non_empty), Vec::new());
    assert_eq!(match_lines(&non_empty, &empty), Vec::new());
}

#[test]
fn middle_insertion_and_deletion_preserve_surrounding_lines() {
    let parent = to_slices(&["a", "b", "c", "d"]);
    let child = to_slices(&["a", "x", "c", "y", "d"]);
    assert_eq!(match_lines(&parent, &child), vec![(0, 0), (2, 2), (3, 4)]);
}

#[test]
fn merge_like_additions_match_each_parent() {
    let branch_a = to_slices(&["base", "from_a"]);
    let branch_b = to_slices(&["base", "from_b"]);
    let merged = to_slices(&["base", "from_a", "from_b"]);

    assert_eq!(match_lines(&branch_a, &merged), vec![(0, 0), (1, 1)]);
    assert_eq!(match_lines(&branch_b, &merged), vec![(0, 0), (1, 2)]);
}

#[test]
fn complete_replacement_matches_nothing() {
    let parent = to_slices(&["old1", "old2"]);
    let child = to_slices(&["new1", "new2", "new3"]);
    assert_eq!(match_lines(&parent, &child), Vec::new());
}

#[test]
fn diff_text_lines_renders_added_deleted_and_modified_hunks() {
    let added = diff_text_lines(b"", b"one\ntwo\n", DEFAULT_CONTEXT_LINES);
    assert_eq!(added.insertions, 2);
    assert_eq!(added.deletions, 0);
    assert_eq!(added.hunks, "@@ -0,0 +1,2 @@\n+one\n+two\n");

    let deleted = diff_text_lines(b"one\ntwo\n", b"", DEFAULT_CONTEXT_LINES);
    assert_eq!(deleted.insertions, 0);
    assert_eq!(deleted.deletions, 2);
    assert_eq!(deleted.hunks, "@@ -1,2 +0,0 @@\n-one\n-two\n");

    let modified = diff_text_lines(b"a\nb\nc\nd\n", b"a\nB\nc\nd\ne\n", 1);
    assert_eq!(modified.insertions, 2);
    assert_eq!(modified.deletions, 1);
    assert!(modified.hunks.contains("@@ -1,4 +1,5 @@\n"));
    assert!(modified.hunks.contains("-b\n+B\n"));
    assert!(modified.hunks.contains("+e\n"));
}

#[test]
fn diff_text_lines_marks_missing_trailing_newline() {
    let diff = diff_text_lines(b"hello", b"world", DEFAULT_CONTEXT_LINES);
    assert_eq!(diff.insertions, 1);
    assert_eq!(diff.deletions, 1);
    assert_eq!(
        diff.hunks,
        "@@ -1,1 +1,1 @@\n-hello\n\\ No newline at end of file\n+world\n\\ No newline at end of file\n"
    );
}

#[test]
fn large_disjoint_diff_and_max_edit_distance_fallback_preserve_prefix_and_suffix() {
    let old_owned: Vec<String> = (0..2_500).map(|i| format!("old-{i}\n")).collect();
    let new_owned: Vec<String> = (0..2_500).map(|i| format!("new-{i}\n")).collect();
    let old_refs: Vec<&[u8]> = old_owned.iter().map(String::as_bytes).collect();
    let new_refs: Vec<&[u8]> = new_owned.iter().map(String::as_bytes).collect();
    assert_eq!(match_lines(&old_refs, &new_refs), Vec::new());

    // Exceeds MAX_EDIT_DISTANCE in the middle; prefix and suffix still match.
    let mut big_old: Vec<String> = vec!["head\n".to_owned()];
    let mut big_new: Vec<String> = vec!["head\n".to_owned()];
    for i in 0..4_200 {
        big_old.push(format!("a-{i}\n"));
        big_new.push(format!("b-{i}\n"));
    }
    big_old.push("tail\n".to_owned());
    big_new.push("tail\n".to_owned());
    let big_old_refs: Vec<&[u8]> = big_old.iter().map(String::as_bytes).collect();
    let big_new_refs: Vec<&[u8]> = big_new.iter().map(String::as_bytes).collect();
    assert_eq!(
        match_lines(&big_old_refs, &big_new_refs),
        vec![(0, 0), (4_201, 4_201)]
    );
}

#[test]
fn max_edit_distance_fallback_triggers_with_shared_interleaved_lines() {
    // Every middle line appears on both sides (so non-shared line filtering
    // retains all 4,200 lines) while exceeding MAX_EDIT_DISTANCE (4,096)
    // in find_middle_snake; prefix and suffix still match.
    let mut old_lines: Vec<String> = vec!["head\n".to_owned()];
    let mut new_lines: Vec<String> = vec!["head\n".to_owned()];
    for i in 0..4_200 {
        old_lines.push(format!("shared-{i}\n"));
        new_lines.push(format!("shared-{}\n", 4_199 - i));
    }
    old_lines.push("tail\n".to_owned());
    new_lines.push("tail\n".to_owned());

    let old_refs: Vec<&[u8]> = old_lines.iter().map(String::as_bytes).collect();
    let new_refs: Vec<&[u8]> = new_lines.iter().map(String::as_bytes).collect();
    assert_eq!(
        match_lines(&old_refs, &new_refs),
        vec![(0, 0), (4_201, 4_201)]
    );
}

#[test]
fn diff_text_lines_appends_enclosing_function_type_and_markdown_context() {
    let rust_before = "\
pub(crate) async fn compute(x: i32) -> i32 {
let a = x + 1;
let b = a * 2;
let c = b + 3;
let d = c + 4;
let e = d + 5;
e
}
";
    let rust_after = "\
pub(crate) async fn compute(x: i32) -> i32 {
let a = x + 1;
let b = a * 2;
let c = b + 3;
let d = c + 4;
let e = d + 99;
e
}
";
    let rust_diff = diff_text_lines(rust_before.as_bytes(), rust_after.as_bytes(), 1);
    assert!(
        rust_diff
            .hunks
            .starts_with("@@ -5,3 +5,3 @@ pub(crate) async fn compute(x: i32) -> i32 {\n"),
        "{}",
        rust_diff.hunks
    );

    let md_before = "# Top\n\n## Details\n\nline 1\nline 2\nline 3\nline 4\nold\n";
    let md_after = "# Top\n\n## Details\n\nline 1\nline 2\nline 3\nline 4\nnew\n";
    let md_diff = diff_text_lines(md_before.as_bytes(), md_after.as_bytes(), 1);
    assert!(
        md_diff.hunks.starts_with("@@ -8,2 +8,2 @@ ## Details\n"),
        "{}",
        md_diff.hunks
    );
}

#[test]
fn diff_text_lines_escapes_and_truncates_hunk_context_headers() {
    let long_name = "a".repeat(120);
    let before = format!(
        "fn \x1b[31m{long_name}() {{\n    let l1 = 1;\n    let l2 = 2;\n    let l3 = 3;\n    let l4 = 4;\n    l4\n}}\n"
    );
    let after = format!(
        "fn \x1b[31m{long_name}() {{\n    let l1 = 1;\n    let l2 = 2;\n    let l3 = 3;\n    let l4 = 9;\n    l4\n}}\n"
    );
    let diff = diff_text_lines(before.as_bytes(), after.as_bytes(), 1);
    let header_line = diff.hunks.lines().next().unwrap();
    assert!(
        !header_line.as_bytes().contains(&0x1b),
        "raw ESC leaked in hunk header: {header_line}"
    );
    let ctx = header_line.split_once(" @@ ").unwrap().1;
    assert!(ctx.starts_with("fn \\x1b[31m"), "{ctx}");
    assert!(ctx.ends_with("..."), "{ctx}");
    assert_eq!(ctx.chars().count(), MAX_HUNK_CONTEXT_CHARS);
}

#[test]
fn diff_text_lines_escapes_ansi_bidi_crlf_and_invalid_utf8_while_preserving_tabs_and_utf8() {
    let before = "\told\x1b[31m\nkeep café 日本語\n".as_bytes();
    let after = "new\t\u{202e}spoof\\path\r\nkeep café 日本語\n"
        .as_bytes()
        .iter()
        .copied()
        .chain(*b"raw\xff\xfe")
        .collect::<Vec<u8>>();

    let diff = diff_text_lines(before, &after, DEFAULT_CONTEXT_LINES);
    assert_eq!(diff.deletions, 1);
    assert_eq!(diff.insertions, 2);
    assert!(!diff.hunks.contains('\x1b'));
    assert!(!diff.hunks.contains('\u{202e}'));
    assert!(!diff.hunks.contains('\r'));
    assert_eq!(
        diff.hunks,
        concat!(
            "@@ -1,2 +1,3 @@\n",
            "-\told\\x1b[31m\n",
            "+new\t\\xe2\\x80\\xaespoof\\\\path\\x0d\n",
            " keep café 日本語\n",
            "+raw\\xff\\xfe\n",
            "\\ No newline at end of file\n",
        )
    );
}

#[test]
fn render_patches_styled_does_not_double_escape_hunk_lines() {
    use pqvcs_cli_engine::commands::diff_core::render::render_patches;
    use pqvcs_cli_engine::commands::diff_core::{render_patches_styled, DiffChangeKind, FileDiff};
    use pqvcs_cli_runtime::term::Style;
    use pqvcs_kernel::history::EntryKind;

    let before = b"\tctx\\dir\n\x1b[31mold\r\n";
    let after = "\tctx\\dir\n\t\u{202e}new\\val\r\n".as_bytes();
    let text_diff = diff_text_lines(before, after, DEFAULT_CONTEXT_LINES);
    let patch = format!(
        "diff --ord a/f.txt b/f.txt\n--- a/f.txt\n+++ b/f.txt\n{}",
        text_diff.hunks
    );
    let diffs = vec![FileDiff {
        path: b"f.txt".to_vec(),
        old_path: None,
        similarity: None,
        change: DiffChangeKind::Modified,
        before_kind: Some(EntryKind::File),
        after_kind: Some(EntryKind::File),
        binary: false,
        insertions: Some(text_diff.insertions),
        deletions: Some(text_diff.deletions),
        patch: Some(patch),
    }];

    let mut plain_raw = String::new();
    render_patches(&mut plain_raw, &diffs);

    let mut plain_styled = String::new();
    render_patches_styled(&mut plain_styled, &diffs, Style::plain());
    assert_eq!(plain_styled, plain_raw);
    assert!(plain_styled.contains(" \tctx\\\\dir\n"), "{plain_styled}");
    assert!(
        plain_styled.contains("-\\x1b[31mold\\x0d\n"),
        "{plain_styled}"
    );
    assert!(
        plain_styled.contains("+\t\\xe2\\x80\\xaenew\\\\val\\x0d\n"),
        "{plain_styled}"
    );
    assert!(!plain_styled.contains("\\\\\\\\"));
    assert!(!plain_styled.contains("\\\\x1b"));

    let mut colored = String::new();
    render_patches_styled(&mut colored, &diffs, Style::colored());
    assert!(colored.contains("\x1b["), "{colored}");
    assert!(colored.contains(" \tctx\\\\dir\n"), "{colored}");
    assert!(!colored.contains("\\\\\\\\"), "{colored}");
    assert!(!colored.contains("\\\\x1b"), "{colored}");
    let mut stripped = String::with_capacity(colored.len());
    let mut chars = colored.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            stripped.push(ch);
        }
    }
    assert_eq!(stripped, plain_styled);
    assert!(stripped.contains("-\\x1b[31mold\\x0d\n"), "{stripped}");
    assert!(
        stripped.contains("+\t\\xe2\\x80\\xaenew\\\\val\\x0d\n"),
        "{stripped}"
    );
}

#[test]
fn diff_text_words_highlights_inline_token_changes() {
    let diff = diff_text_words(
        b"the quick brown fox\njumps over the lazy dog\n",
        b"the fast brown fox\njumps over the sleepy dog\n",
        DEFAULT_CONTEXT_LINES,
    );
    assert_eq!(diff.insertions, 2);
    assert_eq!(diff.deletions, 2);
    assert!(diff.hunks.contains("the [-quick-]{+fast+} brown fox\n"));
    assert!(diff
        .hunks
        .contains("jumps over the [-lazy-]{+sleepy+} dog\n"));
}

#[test]
fn compute_similarity_scores_identical_similar_and_disjoint_files() {
    assert_eq!(compute_similarity(b"a\nb\nc\n", b"a\nb\nc\n"), 100);
    let sim = compute_similarity(
        b"line1\nline2\nline3\nline4\n",
        b"line1\nline2\nline3\nLINE4\n",
    );
    assert!((70..100).contains(&sim), "sim={sim}");
    assert_eq!(compute_similarity(b"aaa\nbbb\n", b"xxx\nyyy\n"), 0);
}
