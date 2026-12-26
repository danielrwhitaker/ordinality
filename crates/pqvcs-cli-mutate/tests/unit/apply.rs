use pqvcs_cli_core::wc::merge::{merge_text, MergeOutcome};
use pqvcs_cli_engine::commands::apply_core::hunk::{
    apply_hunks_exact, expected_deleted_file, materialize_created_file, synthesize_three_way,
};
use pqvcs_cli_engine::commands::apply_core::parser::{
    parse_patch, strip_and_validate_path, PatchOp,
};

#[test]
fn parses_standard_unified_diff_modify_create_delete() {
    let patch = b"\
diff --git a/src/a.txt b/src/a.txt
--- a/src/a.txt
+++ b/src/a.txt
@@ -1,3 +1,3 @@
 alpha
-beta
+BETA
 gamma
diff --git a/new.txt b/new.txt
new file mode 100755
--- /dev/null
+++ b/new.txt
@@ -0,0 +1,2 @@
+#!/bin/sh
+echo hi
diff --git a/old.txt b/old.txt
deleted file mode 100644
--- a/old.txt
+++ /dev/null
@@ -1,2 +0,0 @@
-gone1
-gone2
";
    let files = parse_patch(patch, 1, false).unwrap();
    assert_eq!(files.len(), 3);
    assert_eq!(files[0].path, b"src/a.txt");
    assert_eq!(files[0].op, PatchOp::Modify);
    assert_eq!(files[0].hunks.len(), 1);

    assert_eq!(files[1].path, b"new.txt");
    assert_eq!(files[1].op, PatchOp::Create);
    assert!(files[1].executable);
    assert_eq!(
        materialize_created_file(&files[1].hunks).unwrap(),
        b"#!/bin/sh\necho hi\n"
    );

    assert_eq!(files[2].path, b"old.txt");
    assert_eq!(files[2].op, PatchOp::Delete);
    assert_eq!(
        expected_deleted_file(&files[2].hunks).unwrap(),
        b"gone1\ngone2\n"
    );
}

#[test]
fn handles_no_newline_at_end_of_file_markers() {
    let patch = b"\
--- a/file.txt
+++ b/file.txt
@@ -1,2 +1,2 @@
 first
-second
\\ No newline at end of file
+SECOND
\\ No newline at end of file
";
    let files = parse_patch(patch, 1, false).unwrap();
    let applied = apply_hunks_exact(b"first\nsecond", &files[0].hunks).unwrap();
    assert_eq!(applied, b"first\nSECOND");

    // Adding a trailing newline where none existed.
    let patch_add_nl = b"\
--- a/file.txt
+++ b/file.txt
@@ -1 +1 @@
-hello
\\ No newline at end of file
+hello
";
    let files2 = parse_patch(patch_add_nl, 1, false).unwrap();
    let applied2 = apply_hunks_exact(b"hello", &files2[0].hunks).unwrap();
    assert_eq!(applied2, b"hello\n");

    // Reversing restores the missing trailing newline.
    let files2_rev = parse_patch(patch_add_nl, 1, true).unwrap();
    let reverted = apply_hunks_exact(b"hello\n", &files2_rev[0].hunks).unwrap();
    assert_eq!(reverted, b"hello");
}

#[test]
fn reverse_swaps_create_delete_and_hunk_lines() {
    let patch = b"\
--- a/notes.txt
+++ b/notes.txt
@@ -1,3 +1,4 @@
 one
-two
+TWO
+two-point-five
 three
";
    let forward = parse_patch(patch, 1, false).unwrap();
    let updated = apply_hunks_exact(b"one\ntwo\nthree\n", &forward[0].hunks).unwrap();
    assert_eq!(updated, b"one\nTWO\ntwo-point-five\nthree\n");

    let reversed = parse_patch(patch, 1, true).unwrap();
    let back = apply_hunks_exact(&updated, &reversed[0].hunks).unwrap();
    assert_eq!(back, b"one\ntwo\nthree\n");
}

#[test]
fn rejects_binary_summary_without_payload() {
    let summary = b"\
diff --git a/img.png b/img.png
index 1111111..2222222 100644
Binary files a/img.png and b/img.png differ
";
    let err = parse_patch(summary, 1, false).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("--binary"), "{msg}");
}

#[test]
fn parses_pure_rename_and_copy_with_reverse() {
    let rename_only = b"\
diff --git a/old.rs b/new.rs
similarity index 100%
rename from old.rs
rename to new.rs
";
    let fwd = parse_patch(rename_only, 1, false).unwrap();
    assert_eq!(fwd.len(), 1);
    assert_eq!(fwd[0].op, PatchOp::Rename);
    assert_eq!(fwd[0].old_path.as_deref(), Some(b"old.rs".as_slice()));
    assert_eq!(fwd[0].path, b"new.rs");
    assert!(fwd[0].hunks.is_empty());

    let rev = parse_patch(rename_only, 1, true).unwrap();
    assert_eq!(rev.len(), 1);
    assert_eq!(rev[0].op, PatchOp::Rename);
    assert_eq!(rev[0].old_path.as_deref(), Some(b"new.rs".as_slice()));
    assert_eq!(rev[0].path, b"old.rs");

    let copy_only = b"\
diff --git a/src.txt b/dst.txt
similarity index 100%
copy from src.txt
copy to dst.txt
";
    let fwd_copy = parse_patch(copy_only, 1, false).unwrap();
    assert_eq!(fwd_copy.len(), 1);
    assert_eq!(fwd_copy[0].op, PatchOp::Copy);
    assert_eq!(fwd_copy[0].old_path.as_deref(), Some(b"src.txt".as_slice()));
    assert_eq!(fwd_copy[0].path, b"dst.txt");

    let rev_copy = parse_patch(copy_only, 1, true).unwrap();
    assert_eq!(rev_copy.len(), 1);
    assert_eq!(rev_copy[0].op, PatchOp::Delete);
    assert_eq!(rev_copy[0].old_path.as_deref(), Some(b"src.txt".as_slice()));
    assert_eq!(rev_copy[0].path, b"dst.txt");
}

#[test]
fn rejects_unsafe_rename_and_copy_paths() {
    let bad_rename = b"\
diff --git a/old.rs b/../escape.rs
similarity index 100%
rename from old.rs
rename to ../escape.rs
";
    assert!(parse_patch(bad_rename, 1, false).is_err());

    let bad_copy = b"\
diff --git a/.ord/config b/copy.txt
similarity index 100%
copy from .ord/config
copy to copy.txt
";
    assert!(parse_patch(bad_copy, 1, false).is_err());
}

#[test]
fn rejects_unsafe_and_unportable_paths() {
    assert!(strip_and_validate_path(b"/etc/passwd", 0).is_err());
    assert!(strip_and_validate_path(b"/etc/passwd", 1).is_err());
    assert!(strip_and_validate_path(b"a/../escape.txt", 1).is_err());
    assert!(strip_and_validate_path(b"a/sub/../../escape.txt", 1).is_err());
    assert!(strip_and_validate_path(b"a/.ord/config", 1).is_err());
    assert!(strip_and_validate_path(b"a/.git/HEAD", 1).is_err());
    assert!(strip_and_validate_path(b"a/.o\xe2\x80\x8crd/config", 1).is_err());
    assert!(strip_and_validate_path(b"a/CON.txt", 1).is_err());
    assert!(strip_and_validate_path(b"a/NUL", 1).is_err());
    assert!(strip_and_validate_path(b"a/foo\\bar.txt", 1).is_err());
    assert!(strip_and_validate_path(b"a/foo\0bar.txt", 1).is_err());
    assert!(strip_and_validate_path(b"C:/Windows/win.ini", 0).is_err());

    assert_eq!(
        strip_and_validate_path(b"a/src/lib.rs", 1).unwrap(),
        b"src/lib.rs"
    );
    assert_eq!(
        strip_and_validate_path(b"src/lib.rs", 0).unwrap(),
        b"src/lib.rs"
    );
    assert_eq!(
        strip_and_validate_path(b"prefix/a/src/lib.rs", 2).unwrap(),
        b"src/lib.rs"
    );
}

#[test]
fn three_way_synthesis_merges_clean_hunk_and_conflicts_overlapping_hunk() {
    let patch = b"\
--- a/doc.txt
+++ b/doc.txt
@@ -1,3 +1,3 @@
 line1
-line2_base
+line2_patch
 line3
";
    let files = parse_patch(patch, 1, false).unwrap();
    let ours = b"line1\nline2_ours\nline3\n";
    assert!(apply_hunks_exact(ours, &files[0].hunks).is_err());

    let (base, theirs) = synthesize_three_way(ours, &files[0].hunks);
    assert_eq!(base, b"line1\nline2_base\nline3\n");
    assert_eq!(theirs, b"line1\nline2_patch\nline3\n");

    let outcome = merge_text(ours, &base, &theirs);
    assert!(
        matches!(outcome, MergeOutcome::Conflict { hunks: 1, .. }),
        "{outcome:?}"
    );
}
