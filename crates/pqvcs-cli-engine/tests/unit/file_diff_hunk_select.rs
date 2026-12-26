use pqvcs_cli_engine::commands::apply_core::hunk::apply_hunks_exact;
use pqvcs_cli_engine::commands::file_diff::diff_text_hunks;
use pqvcs_cli_engine::commands::file_diff::hunk_select::prompt_select_hunks;
use pqvcs_cli_engine::commands::file_diff::hunk_select::split_hunk;
use pqvcs_cli_engine::commands::file_diff::hunk_select::FileDiffCandidate;
use pqvcs_cli_engine::commands::file_diff::hunk_select::FileDiffKind;
use pqvcs_cli_engine::commands::file_diff::hunk_select::SelectedFile;
use pqvcs_cli_engine::commands::file_diff::DEFAULT_CONTEXT_LINES;
use pqvcs_cli_engine::wc::state::Entry;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;

use std::io::Cursor;

#[test]
fn split_hunk_splits_compound_hunk_into_non_overlapping_subhunks() {
    let before = b"a\nb\nc\nd\ne\n";
    let after = b"a\nB\nc\nD\ne\n";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    assert_eq!(hunks.len(), 1, "expected one compound hunk");

    let parts = split_hunk(&hunks[0]).expect("compound hunk must be splittable");
    assert_eq!(parts.len(), 2);

    // First sub-hunk only
    assert_eq!(
        apply_hunks_exact(before, &[parts[0].clone()]).unwrap(),
        b"a\nB\nc\nd\ne\n"
    );
    // Second sub-hunk only
    assert_eq!(
        apply_hunks_exact(before, &[parts[1].clone()]).unwrap(),
        b"a\nb\nc\nD\ne\n"
    );
    // Both sub-hunks together
    assert_eq!(apply_hunks_exact(before, &parts).unwrap(), after);
}

#[test]
fn split_hunk_returns_none_for_atomic_hunk() {
    let before = b"line1\nline2\nline3\n";
    let after = b"line1\nLINE2\nline3\n";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    assert_eq!(hunks.len(), 1);
    assert!(split_hunk(&hunks[0]).is_none());
}

#[test]
fn prompt_select_hunks_handles_split_accept_skip_all_drop_quit_help() {
    let before = b"a\nb\nc\nd\ne\n";
    let after = b"a\nB\nc\nD\ne\n";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    let dummy_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"dummy");
    let candidates = vec![FileDiffCandidate {
        path: b"file.txt".to_vec(),
        kind: FileDiffKind::TextHunks {
            base_bytes: before.to_vec(),
            base_entry: Entry {
                kind: EntryKind::File,
                target: dummy_id,
            },
            target_kind: EntryKind::File,
            hunks,
        },
    }];

    let mut input = Cursor::new(b"?\ns\ny\nn\n");
    let mut out = Vec::new();
    let selection = prompt_select_hunks(&candidates, "Save", &mut input, &mut out).unwrap();
    assert!(selection.has_accepted());
    let SelectedFile::TextHunks {
        accepted, rejected, ..
    } = &selection.files[0]
    else {
        panic!("expected TextHunks");
    };
    assert_eq!(accepted.len(), 1);
    assert_eq!(rejected.len(), 1);
    assert_eq!(
        apply_hunks_exact(before, accepted).unwrap(),
        b"a\nB\nc\nd\ne\n"
    );
    assert_eq!(
        apply_hunks_exact(before, rejected).unwrap(),
        b"a\nb\nc\nD\ne\n"
    );
}
