use pqvcs_cli_engine::commands::diff_core::FileDiff;
use pqvcs_cli_inspect::commands::range_diff::{
    normalize_revision_patch, pair_revisions, MatchMethod, RawPair,
};
use pqvcs_kernel::history::ChangeId;

fn cid(byte: u8) -> ChangeId {
    ChangeId([byte; ChangeId::LEN])
}

#[test]
fn normalize_revision_patch_strips_line_numbers_from_hunk_headers() {
    let diff_a = FileDiff {
        path: b"a.txt".to_vec(),
        old_path: None,
        similarity: None,
        change: pqvcs_cli_engine::commands::diff_core::DiffChangeKind::Modified,
        before_kind: None,
        after_kind: None,
        binary: false,
        insertions: Some(1),
        deletions: Some(0),
        patch: Some(
            "diff --ord a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -2,3 +2,4 @@\n ctx\n+added\n"
                .to_owned(),
        ),
    };
    let diff_b = FileDiff {
        patch: Some(
            "diff --ord a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -10,3 +10,4 @@\n ctx\n+added\n"
                .to_owned(),
        ),
        ..diff_a.clone()
    };
    assert_eq!(
        normalize_revision_patch(&[diff_a]),
        normalize_revision_patch(&[diff_b])
    );
}

#[test]
fn normalize_revision_patch_preserves_raw_crlf_and_backslashes() {
    let base = FileDiff {
        path: b"win.txt".to_vec(),
        old_path: None,
        similarity: None,
        change: pqvcs_cli_engine::commands::diff_core::DiffChangeKind::Modified,
        before_kind: None,
        after_kind: None,
        binary: false,
        insertions: Some(1),
        deletions: Some(1),
        patch: Some(
            "diff --ord a/win.txt b/win.txt\n--- a/win.txt\n+++ b/win.txt\n@@ -1,2 +1,2 @@\n ctx\\dir\r\n-old\\val\r\n+new\\val\r\n"
                .to_owned(),
        ),
    };
    let shifted = FileDiff {
        patch: Some(
            "diff --ord a/win.txt b/win.txt\n--- a/win.txt\n+++ b/win.txt\n@@ -10,2 +10,2 @@\n ctx\\dir\r\n-old\\val\r\n+new\\val\r\n"
                .to_owned(),
        ),
        ..base.clone()
    };
    let lf_only = FileDiff {
        patch: Some(
            "diff --ord a/win.txt b/win.txt\n--- a/win.txt\n+++ b/win.txt\n@@ -1,2 +1,2 @@\n ctx\\dir\n-old\\val\n+new\\val\n"
                .to_owned(),
        ),
        ..base.clone()
    };

    let norm_base = normalize_revision_patch(&[base]);
    let norm_shifted = normalize_revision_patch(&[shifted]);
    let norm_lf = normalize_revision_patch(&[lf_only]);

    assert_eq!(norm_base, norm_shifted);
    assert!(norm_base.contains(" ctx\\dir\r\n"), "{norm_base:?}");
    assert_ne!(norm_base, norm_lf);
}

#[test]
fn pair_revisions_prefers_change_id_then_similarity_fallback() {
    let c1 = cid(1);
    let c2 = cid(2);
    let c3 = cid(3);
    let c4 = cid(4);

    let left = vec![
        (
            c1,
            "diff --ord a/f b/f\n@@\n+alpha\n+beta\n",
            b"first".as_slice(),
        ),
        (
            c2,
            "diff --ord a/g b/g\n@@\n+only-left\n",
            b"dropped".as_slice(),
        ),
        (
            c3,
            "diff --ord a/h b/h\n@@\n+one\n+two\n+three\n+four\n",
            b"dup".as_slice(),
        ),
    ];
    let right = vec![
        (
            c1,
            "diff --ord a/f b/f\n@@\n+alpha\n+beta-edit\n",
            b"first".as_slice(),
        ),
        (
            c4,
            "diff --ord a/h b/h\n@@\n+one\n+two\n+three\n+four\n",
            b"dup".as_slice(),
        ),
        (
            cid(5),
            "diff --ord a/n b/n\n@@\n+brand-new\n",
            b"added".as_slice(),
        ),
    ];

    let pairs = pair_revisions(&left, &right);
    assert_eq!(
        pairs,
        vec![
            RawPair {
                old_idx: Some(0),
                new_idx: Some(0),
                matched_by: Some(MatchMethod::ChangeId),
            },
            RawPair {
                old_idx: Some(1),
                new_idx: None,
                matched_by: None,
            },
            RawPair {
                old_idx: Some(2),
                new_idx: Some(1),
                matched_by: Some(MatchMethod::PatchSimilarity),
            },
            RawPair {
                old_idx: None,
                new_idx: Some(2),
                matched_by: None,
            },
        ]
    );
}
