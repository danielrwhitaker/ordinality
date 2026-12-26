use pqvcs_cli_core::wc::merge::{
    contains_conflict_markers, is_utf8_text, is_utf8_text_prefix, looks_binary, merge_text,
    MergeOutcome, BINARY_DETECTION_WINDOW,
};

#[test]
fn non_overlapping_edits_merge_cleanly() {
    let base = b"line 1\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n";
    let current = b"line 1 (user)\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n";
    let other = b"line 1\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n";

    let got = merge_text(current, base, other);
    assert_eq!(
        got,
        MergeOutcome::Clean(
            b"line 1 (user)\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n".to_vec()
        )
    );
}

#[test]
fn identical_edits_on_both_sides_merge_cleanly() {
    let base = b"a\nb\nc\n";
    let current = b"a\nB\nc\n";
    let other = b"a\nB\nc\n";

    assert_eq!(
        merge_text(current, base, other),
        MergeOutcome::Clean(b"a\nB\nc\n".to_vec())
    );
}

#[test]
fn overlapping_edit_emits_hunk_markers_only_around_conflict() {
    let base = b"line 1\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n";
    let current = b"line 1\nline 2\nline 3\nline 4\nline 5 (user)\nline 6\n";
    let other = b"line 1\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n";

    let got = merge_text(current, base, other);
    let want = b"line 1\nline 2\nline 3\nline 4\n\
<<<<<<< current\n\
line 5 (user)\n\
||||||| after agent run\n\
line 5 (agent)\n\
=======\n\
line 5 (before)\n\
>>>>>>> before agent run\n\
line 6\n";
    assert_eq!(
        got,
        MergeOutcome::Conflict {
            bytes: want.to_vec(),
            hunks: 1,
        }
    );
    assert_eq!(got.conflict_hunk_count(), 1);
}

#[test]
fn multiple_disjoint_conflicts_report_accurate_hunk_count() {
    let base = b"a\nb1\nc\nd\ne1\nf\n";
    let current = b"a\nb_cur\nc\nd\ne_cur\nf\n";
    let other = b"a\nb_oth\nc\nd\ne_oth\nf\n";

    let got = merge_text(current, base, other);
    assert_eq!(got.conflict_hunk_count(), 2);
    assert!(matches!(got, MergeOutcome::Conflict { hunks: 2, .. }));
}

#[test]
fn mixed_clean_and_conflicting_hunks_auto_merge_clean_parts() {
    let base = b"h1\nc1\nc2\nmid_base\nc3\nc4\ntail_agent\n";
    let current = b"h1_user\nc1\nc2\nmid_user\nc3\nc4\ntail_agent\n";
    let other = b"h1\nc1\nc2\nmid_before\nc3\nc4\ntail_before\n";

    let got = merge_text(current, base, other);
    let want = b"h1_user\nc1\nc2\n\
<<<<<<< current\n\
mid_user\n\
||||||| after agent run\n\
mid_base\n\
=======\n\
mid_before\n\
>>>>>>> before agent run\n\
c3\nc4\ntail_before\n";
    assert_eq!(
        got,
        MergeOutcome::Conflict {
            bytes: want.to_vec(),
            hunks: 1,
        }
    );
}

#[test]
fn insertions_and_deletions_at_distinct_positions_merge_cleanly() {
    let base = b"a\nb\nc\nd\n";
    let current = b"header\na\nb\nc\nd\n";
    let other = b"a\nb\nd\nfooter\n";

    assert_eq!(
        merge_text(current, base, other),
        MergeOutcome::Clean(b"header\na\nb\nd\nfooter\n".to_vec())
    );
}

#[test]
fn conflicting_insertions_at_same_point_emit_conflict() {
    let base = b"a\nb\n";
    let current = b"a\nfrom_current\nb\n";
    let other = b"a\nfrom_other\nb\n";

    let got = merge_text(current, base, other);
    let want = b"a\n\
<<<<<<< current\n\
from_current\n\
||||||| after agent run\n\
=======\n\
from_other\n\
>>>>>>> before agent run\n\
b\n";
    assert_eq!(
        got,
        MergeOutcome::Conflict {
            bytes: want.to_vec(),
            hunks: 1,
        }
    );
}

#[test]
fn crlf_and_missing_trailing_newline_are_preserved() {
    let base = b"one\r\ntwo\r\nthree";
    let current = b"ONE\r\ntwo\r\nthree";
    let other = b"one\r\ntwo\r\nTHREE";

    assert_eq!(
        merge_text(current, base, other),
        MergeOutcome::Clean(b"ONE\r\ntwo\r\nTHREE".to_vec())
    );
}

#[test]
fn merge_is_deterministic() {
    let base = b"1\n2\n3\n4\n5\n";
    let current = b"1\n2c\n3\n4c\n5\n";
    let other = b"1\n2o\n3\n4\n5o\n";
    let first = merge_text(current, base, other);
    for _ in 0..10 {
        assert_eq!(merge_text(current, base, other), first);
    }
}

#[test]
fn contains_conflict_markers_detects_markers_without_markdown_false_positive() {
    assert!(contains_conflict_markers(
        b"ok\n<<<<<<< current\na\n||||||| after agent run\nb\n=======\nc\n>>>>>>> before agent run\n"
    ));
    assert!(contains_conflict_markers(
        b"<<<<<<< HEAD\na\n=======\nb\n>>>>>>> branch\n"
    ));
    assert!(!contains_conflict_markers(
        b"Heading\n=======\nNormal text\n"
    ));
    assert!(!contains_conflict_markers(b"clean file\n"));
}

#[test]
fn is_utf8_text_rejects_nul_and_invalid_utf8() {
    assert!(is_utf8_text(b"hello\nworld\n"));
    assert!(is_utf8_text(b""));
    assert!(!is_utf8_text(b"a\0b"));
    assert!(!is_utf8_text(b"\xff\xfe"));
}

#[test]
fn is_utf8_text_prefix_handles_boundary_multibyte_and_binary() {
    assert!(is_utf8_text_prefix(b"hello\n", false));
    assert!(!is_utf8_text_prefix(b"a\0b", true));
    assert!(!is_utf8_text_prefix(b"\xff\xfe", true));

    // Incomplete trailing 4-byte UTF-8 char (first 2 bytes of U+1F600):
    // allowed when truncated, rejected at EOF.
    let truncated_char = b"hello\xf0\x9f";
    assert!(is_utf8_text_prefix(truncated_char, true));
    assert!(!is_utf8_text_prefix(truncated_char, false));
}

#[test]
fn nul_past_detection_window_is_text_and_inside_is_binary() {
    let mut late = vec![b'a'; BINARY_DETECTION_WINDOW];
    late.push(0);
    assert!(!looks_binary(&late));
    assert!(is_utf8_text(&late));
    assert!(is_utf8_text_prefix(&late, true));
    let mut edge = vec![b'a'; BINARY_DETECTION_WINDOW - 1];
    edge.push(0);
    assert!(looks_binary(&edge));
    assert!(!is_utf8_text(&edge));
    assert!(!is_utf8_text_prefix(&edge, true));
}

#[test]
fn late_nul_files_merge_cleanly() {
    let pad = "x\n".repeat(BINARY_DETECTION_WINDOW);
    let base = format!("a\n{pad}b\0\nc\n");
    let ours = base.replacen("a\n", "A\n", 1);
    let theirs = base.replacen("c\n", "C\n", 1);
    let want = format!("A\n{pad}b\0\nC\n");
    let out = merge_text(ours.as_bytes(), base.as_bytes(), theirs.as_bytes());
    assert_eq!(out, MergeOutcome::Clean(want.into_bytes()));
}
