use pqvcs_cli_core::wc::conflict::{
    classify_multi, contains_markers, is_mode_only_conflict, render, render_multi, render_preview,
    render_preview_multi, render_sides, render_sides_for_origin, summarize, summarize_multi,
    ConflictKind, Side,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{
    Conflict, ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree,
};
use pqvcs_kernel::store::ObjectStore;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::store::MemoryStore;

fn bytes(s: &[u8]) -> Side {
    Side::Bytes(s.to_vec())
}

#[test]
fn text_sides_get_markers_with_every_side() {
    let got = render_sides(&bytes(b"mine\n"), &bytes(b"agent"), &bytes(b"old\n")).unwrap();
    let want = b"<<<<<<< current\nmine\n||||||| after agent run\nagent\n=======\nold\n>>>>>>> before agent run\n";
    assert_eq!(got, want.to_vec());
}

#[test]
fn overlapping_multiline_text_emits_hunk_markers_only() {
    let cur = bytes(b"header\nline 2\nuser edit\nfooter\n");
    let base = bytes(b"header\nline 2\nagent edit\nfooter\n");
    let oth = bytes(b"header\nline 2\nbefore edit\nfooter\n");
    let got = render_sides(&cur, &base, &oth).unwrap();
    let want = concat!(
        "header\nline 2\n",
        "<<<<<<< current\n",
        "user edit\n",
        "||||||| after agent run\n",
        "agent edit\n",
        "=======\n",
        "before edit\n",
        ">>>>>>> before agent run\n",
        "footer\n",
    )
    .as_bytes();
    assert_eq!(got, want.to_vec());
    // Deterministic across repeated calls.
    assert_eq!(render_sides(&cur, &base, &oth).unwrap(), want.to_vec());
}

#[test]
fn absent_sides_are_empty_sections() {
    let got = render_sides(&Side::Absent, &bytes(b"b\n"), &Side::Absent).unwrap();
    let want = b"<<<<<<< current\n||||||| after agent run\nb\n=======\n>>>>>>> before agent run\n";
    assert_eq!(got, want.to_vec());
    // An empty side adds no line either.
    let got = render_sides(&bytes(b""), &Side::Absent, &bytes(b"x")).unwrap();
    assert!(got.starts_with(b"<<<<<<< current\n||||||| after agent run\n=======\nx\n"));
}

#[test]
fn binary_writes_the_current_side_or_nothing() {
    let bin = bytes(b"a\0b");
    assert_eq!(
        render_sides(&bytes(b"cur"), &Side::Absent, &bin),
        Some(b"cur".to_vec())
    );
    assert_eq!(
        render_sides(&bin, &bytes(b"x"), &bytes(b"y")),
        Some(b"a\0b".to_vec())
    );
    assert_eq!(render_sides(&Side::Absent, &Side::Absent, &bin), None);
    // Invalid UTF-8 is binary too.
    assert_eq!(
        render_sides(&bytes(b"cur"), &bytes(b"\xff"), &Side::Absent),
        Some(b"cur".to_vec())
    );
    // A directory side has no text, and as the current side writes nothing.
    assert_eq!(
        render_sides(&Side::Opaque, &bytes(b"x"), &bytes(b"y")),
        None
    );
    assert_eq!(
        render_sides(&bytes(b"c"), &Side::Opaque, &bytes(b"y")),
        Some(b"c".to_vec())
    );
}

#[test]
fn render_reads_sides_from_the_store() {
    let alg = HashAlgorithm::Sha384;
    let store = MemoryStore::new(alg);
    let put = |b: &[u8]| store_file(&store, alg, b, &ChunkerParams::default()).unwrap();
    let conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        base: ConflictSide::entry(EntryKind::File, put(b"base\n")),
        current: ConflictSide::entry(EntryKind::Executable, put(b"cur\n")),
        other: ConflictSide::absent(),
    };
    let got = render(&store, &conflict).unwrap().unwrap();
    assert!(got.starts_with(b"<<<<<<< current\ncur\n||||||| after agent run\nbase\n"));
}

#[test]
fn summarize_classifies_text_binary_directory_and_absent_conflicts() {
    let alg = HashAlgorithm::Sha384;
    let store = MemoryStore::new(alg);
    let put = |b: &[u8]| store_file(&store, alg, b, &ChunkerParams::default()).unwrap();
    let dir_tree = Tree::new(vec![pqvcs_kernel::history::TreeEntry {
        name: b"a.txt".to_vec(),
        kind: EntryKind::File,
        target: put(b"hi"),
    }])
    .unwrap();
    let dir_id = store.put(&dir_tree.encode().unwrap()).unwrap();

    let text_conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        current: ConflictSide::entry(EntryKind::File, put(b"cur")),
        base: ConflictSide::entry(EntryKind::File, put(b"after")),
        other: ConflictSide::entry(EntryKind::Executable, put(b"before")),
    };
    let text_sum = summarize(&store, &text_conflict).unwrap();
    assert_eq!(text_sum.kind, ConflictKind::Text);
    assert_eq!(text_sum.hunk_count, Some(1));
    assert_eq!(text_sum.current.render_detailed(), "file (3 bytes)");
    assert_eq!(text_sum.after.render_detailed(), "file (5 bytes)");
    assert_eq!(text_sum.before.render_detailed(), "executable (6 bytes)");

    let symlink_conflict = Conflict {
        origin: ConflictOrigin::Merge,
        current: ConflictSide::entry(EntryKind::Symlink, put(b"target-a")),
        base: ConflictSide::entry(EntryKind::Symlink, put(b"target-base")),
        other: ConflictSide::entry(EntryKind::Symlink, put(b"target-b")),
    };
    let sym_sum = summarize(&store, &symlink_conflict).unwrap();
    assert_eq!(sym_sum.kind, ConflictKind::Symlink);
    assert!(!sym_sum.kind.is_text());
    assert_eq!(sym_sum.kind.as_str(), "symlink");
    assert_eq!(sym_sum.hunk_count, None);
    assert_eq!(sym_sum.current.render_detailed(), "symlink (8 bytes)");
    assert_eq!(sym_sum.after.render_detailed(), "symlink (11 bytes)");
    assert_eq!(sym_sum.before.render_detailed(), "symlink (8 bytes)");
    assert_eq!(render(&store, &symlink_conflict).unwrap(), None);

    let file_vs_symlink = Conflict {
        origin: ConflictOrigin::Merge,
        current: ConflictSide::entry(EntryKind::File, put(b"cur\n")),
        base: ConflictSide::entry(EntryKind::File, put(b"base\n")),
        other: ConflictSide::entry(EntryKind::Symlink, put(b"target")),
    };
    let fvs_sum = summarize(&store, &file_vs_symlink).unwrap();
    assert_eq!(fvs_sum.kind, ConflictKind::Symlink);
    assert_eq!(fvs_sum.hunk_count, None);
    assert_eq!(fvs_sum.before.render_detailed(), "symlink (6 bytes)");
    assert_eq!(render(&store, &file_vs_symlink).unwrap(), None);

    let binary_conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        current: ConflictSide::entry(EntryKind::File, put(b"\x00\x01")),
        base: ConflictSide::entry(EntryKind::File, put(b"\x00\x02\x03")),
        other: ConflictSide::absent(),
    };
    let bin_sum = summarize(&store, &binary_conflict).unwrap();
    assert_eq!(bin_sum.kind, ConflictKind::Binary);
    assert_eq!(bin_sum.hunk_count, None);
    assert_eq!(bin_sum.current.render_detailed(), "file (2 bytes)");
    assert_eq!(bin_sum.after.render_detailed(), "file (3 bytes)");
    assert_eq!(bin_sum.before.render_detailed(), "absent");

    let absent_conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        current: ConflictSide::absent(),
        base: ConflictSide::entry(EntryKind::File, put(b"\x00")),
        other: ConflictSide::entry(EntryKind::File, put(b"\xff")),
    };
    let absent_sum = summarize(&store, &absent_conflict).unwrap();
    assert_eq!(absent_sum.kind, ConflictKind::Absent);
    assert_eq!(absent_sum.hunk_count, None);
    assert_eq!(absent_sum.current.render_detailed(), "absent");

    let dir_conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        current: ConflictSide::entry(EntryKind::Directory, dir_id),
        base: ConflictSide::absent(),
        other: ConflictSide::entry(EntryKind::File, put(b"x")),
    };
    let dir_sum = summarize(&store, &dir_conflict).unwrap();
    assert_eq!(dir_sum.kind, ConflictKind::Directory);
    assert_eq!(dir_sum.hunk_count, None);
    assert_eq!(dir_sum.current.render_detailed(), "directory (1 entry)");
    assert_eq!(dir_sum.after.render_detailed(), "absent");
    assert_eq!(dir_sum.before.render_detailed(), "file (1 byte)");
}

#[test]
fn summarize_counts_multiple_text_hunks_and_preview_bounds_context() {
    let alg = HashAlgorithm::Sha384;
    let store = MemoryStore::new(alg);
    let put = |b: &[u8]| store_file(&store, alg, b, &ChunkerParams::default()).unwrap();

    let base = b"l1\nl2\nl3\nl4\nl5\nhunk1_base\nl7\nl8\nl9\nl10\nl11\nl12\nl13\nl14\nl15\nhunk2_base\nl17\nl18\nl19\nl20\n";
    let ours = b"l1\nl2\nl3\nl4\nl5\nhunk1_ours\nl7\nl8\nl9\nl10\nl11\nl12\nl13\nl14\nl15\nhunk2_ours\nl17\nl18\nl19\nl20\n";
    let theirs = b"l1\nl2\nl3\nl4\nl5\nhunk1_theirs\nl7\nl8\nl9\nl10\nl11\nl12\nl13\nl14\nl15\nhunk2_theirs\nl17\nl18\nl19\nl20\n";

    let conflict = Conflict {
        origin: ConflictOrigin::Merge,
        current: ConflictSide::entry(EntryKind::File, put(ours)),
        base: ConflictSide::entry(EntryKind::File, put(base)),
        other: ConflictSide::entry(EntryKind::File, put(theirs)),
    };

    let summary = summarize(&store, &conflict).unwrap();
    assert_eq!(summary.kind, ConflictKind::Text);
    assert_eq!(summary.hunk_count, Some(2));

    let preview = render_preview(&store, &conflict, 2).unwrap();
    assert!(preview.contains("@@ lines "), "{preview}");
    assert!(preview.contains(" | <<<<<<< ours\n"), "{preview}");
    assert!(preview.contains(" | ||||||| base\n"), "{preview}");
    assert!(preview.contains(" | >>>>>>> theirs\n"), "{preview}");
    assert!(preview.contains("...\n"), "{preview}");
    // Distant context lines l1, l2, l11, l20 should be omitted.
    assert!(!preview.contains("l1\n"), "{preview}");
    assert!(!preview.contains("l11\n"), "{preview}");
    assert!(!preview.contains("l20\n"), "{preview}");
    // Adjacent context lines should be preserved with line numbers.
    assert!(preview.contains(" 4 | l4\n 5 | l5\n"), "{preview}");
    assert!(
        preview.contains(" | l7\n") && preview.contains(" | l8\n"),
        "{preview}"
    );
}

#[test]
fn render_preview_multi_bounds_large_multi_sided_text_and_escapes_controls() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put = |data: &[u8]| {
        store_file(
            &store,
            HashAlgorithm::Sha384,
            data,
            &ChunkerParams::default(),
        )
        .unwrap()
    };

    let make_lines = |prefix: &str, count: usize| -> Vec<u8> {
        let mut s = String::new();
        for i in 1..=count {
            if i == 2 {
                s.push_str(&format!("{prefix}-\x1b[31minject\n"));
            } else {
                s.push_str(&format!("{prefix}-line-{i}\n"));
            }
        }
        s.into_bytes()
    };

    let mc = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![
            ConflictSide::entry(EntryKind::File, put(&make_lines("b1", 40))),
            ConflictSide::entry(EntryKind::File, put(&make_lines("b2", 40))),
        ],
        adds: vec![
            ConflictSide::entry(EntryKind::File, put(&make_lines("s1", 40))),
            ConflictSide::entry(EntryKind::File, put(&make_lines("s2", 40))),
            ConflictSide::entry(EntryKind::File, put(&make_lines("s3", 40))),
        ],
    };

    let preview = render_preview_multi(&store, &mc, 3).unwrap();
    assert!(
        preview.contains("@@ conflict (3 sides, 2 bases) @@\n"),
        "{preview}"
    );
    assert!(
        preview.contains("<<<<<<< conflict (3 sides)\n"),
        "{preview}"
    );
    assert!(preview.contains("+++++++ side 1\n"), "{preview}");
    assert!(preview.contains("------- base 1\n"), "{preview}");
    assert!(preview.contains("+++++++ side 3\n"), "{preview}");
    assert!(preview.contains(">>>>>>> conflict ends\n"), "{preview}");
    // Bounded: head and tail lines present, middle lines omitted.
    assert!(preview.contains(" 1 | s1-line-1\n"), "{preview}");
    assert!(preview.contains("40 | s1-line-40\n"), "{preview}");
    assert!(preview.contains("... (30 lines omitted)\n"), "{preview}");
    assert!(!preview.contains("s1-line-20\n"), "{preview}");
    // Untrusted ANSI escape bytes are escaped, never emitted raw.
    assert!(!preview.contains('\x1b'), "{preview}");
    assert!(preview.contains("\\x1b[31minject\n"), "{preview}");
}

#[test]
fn contains_markers_detects_text_markers_and_skips_binary() {
    let rendered = render_sides(&bytes(b"mine\n"), &bytes(b"agent\n"), &bytes(b"old\n"))
        .expect("text conflict renders");
    assert!(contains_markers(&rendered));

    // Individual leftover markers (including CRLF and EOF without trailing newline).
    assert!(contains_markers(b"hello\n<<<<<<< current\nworld\n"));
    assert!(contains_markers(b"hello\r\n||||||| after agent run\r\n"));
    assert!(contains_markers(b"hello\n=======\nworld\n"));
    assert!(contains_markers(b"hello\n>>>>>>> before agent run"));

    // Clean text and near-miss lines do not trigger.
    assert!(!contains_markers(b"resolved content\n"));
    assert!(!contains_markers(b"========\nheading\n"));
    assert!(!contains_markers(b"<<<<<<< current extra\n"));

    // Binary files (NUL byte or invalid UTF-8) are never inspected as text.
    assert!(!contains_markers(b"\x00<<<<<<< current\n=======\n"));
    assert!(!contains_markers(b"\xff\n<<<<<<< current\n"));
}

#[test]
fn renders_and_classifies_multi_sided_conflicts() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put = |data: &[u8]| {
        store_file(
            &store,
            HashAlgorithm::Sha384,
            data,
            &ChunkerParams::default(),
        )
        .unwrap()
    };

    let text_mc = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![
            ConflictSide::entry(EntryKind::File, put(b"base\n")),
            ConflictSide::entry(EntryKind::File, put(b"base\n")),
        ],
        adds: vec![
            ConflictSide::entry(EntryKind::File, put(b"side-a\n")),
            ConflictSide::entry(EntryKind::File, put(b"side-b\n")),
            ConflictSide::entry(EntryKind::File, put(b"side-c")),
        ],
    };
    assert_eq!(
        classify_multi(&store, &text_mc).unwrap(),
        ConflictKind::Text
    );
    let rendered = render_multi(&store, &text_mc).unwrap().unwrap();
    let text = std::str::from_utf8(&rendered).unwrap();
    assert!(text.contains("<<<<<<< conflict (3 sides)\n"));
    assert!(text.contains("+++++++ side 1\nside-a\n"));
    assert!(text.contains("------- base 1\nbase\n"));
    assert!(text.contains("+++++++ side 2\nside-b\n"));
    assert!(text.contains("------- base 2\nbase\n"));
    assert!(text.contains("+++++++ side 3\nside-c\n"));
    assert!(text.contains(">>>>>>> conflict ends\n"));
    assert!(contains_markers(&rendered));

    let binary_mc = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![
            ConflictSide::entry(EntryKind::File, put(b"\x00\x01")),
            ConflictSide::entry(EntryKind::File, put(b"\x00\x01")),
        ],
        adds: vec![
            ConflictSide::entry(EntryKind::File, put(b"\x00\x02")),
            ConflictSide::entry(EntryKind::File, put(b"\x00\x03")),
            ConflictSide::entry(EntryKind::File, put(b"\x00\x04")),
        ],
    };
    assert_eq!(
        classify_multi(&store, &binary_mc).unwrap(),
        ConflictKind::Binary
    );
    assert_eq!(
        render_multi(&store, &binary_mc).unwrap(),
        Some(b"\x00\x02".to_vec())
    );

    let symlink_mc = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![
            ConflictSide::entry(EntryKind::Symlink, put(b"base-target")),
            ConflictSide::entry(EntryKind::Symlink, put(b"base-target")),
        ],
        adds: vec![
            ConflictSide::entry(EntryKind::Symlink, put(b"side-a")),
            ConflictSide::entry(EntryKind::Symlink, put(b"side-b")),
            ConflictSide::entry(EntryKind::File, put(b"side-c\n")),
        ],
    };
    assert_eq!(
        classify_multi(&store, &symlink_mc).unwrap(),
        ConflictKind::Symlink
    );
    assert_eq!(render_multi(&store, &symlink_mc).unwrap(), None);
    assert_eq!(
        render_sides_for_origin(
            ConflictOrigin::Merge,
            &Side::Bytes(b"cur\n".to_vec()),
            &Side::Absent,
            &Side::Symlink(b"target".to_vec()),
        ),
        None
    );
}

#[test]
fn mode_only_conflict_renders_clean_bytes_zero_hunks_and_mode_preview() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put = |data: &[u8]| {
        store_file(
            &store,
            HashAlgorithm::Sha384,
            data,
            &ChunkerParams::default(),
        )
        .unwrap()
    };

    let text = b"#!/bin/sh\necho hello\n";
    let mode_only = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide::entry(EntryKind::File, put(text))],
        adds: vec![
            ConflictSide::entry(EntryKind::Executable, put(text)),
            ConflictSide::entry(EntryKind::File, put(text)),
        ],
    };

    assert!(is_mode_only_conflict(&store, &mode_only).unwrap());
    // Must return the single merged byte buffer without diff3 marker triplication.
    let rendered = render_multi(&store, &mode_only).unwrap().unwrap();
    assert_eq!(rendered, text);
    assert!(!contains_markers(&rendered));

    // Must report 0 conflicting text hunks.
    let summary = summarize_multi(&store, &mode_only).unwrap();
    assert_eq!(summary.kind, ConflictKind::Text);
    assert_eq!(summary.hunk_count, Some(0));

    // Preview must show a side-kind summary instead of duplicated file lines.
    let preview = render_preview_multi(&store, &mode_only, 3).unwrap();
    assert!(preview.contains("mode-only conflict"), "{preview}");
    assert!(
        preview.contains("ours:    executable (21 bytes)"),
        "{preview}"
    );
    assert!(preview.contains("base:    file (21 bytes)"), "{preview}");
    assert!(preview.contains("theirs:  file (21 bytes)"), "{preview}");
    assert!(!preview.contains("<<<<<<<"), "{preview}");
}

#[test]
fn delete_modify_text_conflict_keeps_whole_file_markers_and_one_hunk() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put = |data: &[u8]| {
        store_file(
            &store,
            HashAlgorithm::Sha384,
            data,
            &ChunkerParams::default(),
        )
        .unwrap()
    };

    let delete_modify = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide::entry(EntryKind::File, put(b"base\n"))],
        adds: vec![
            ConflictSide::entry(EntryKind::Executable, put(b"modified\n")),
            ConflictSide::absent(),
        ],
    };

    assert!(!is_mode_only_conflict(&store, &delete_modify).unwrap());
    let rendered = render_multi(&store, &delete_modify).unwrap().unwrap();
    assert!(contains_markers(&rendered));
    let summary = summarize_multi(&store, &delete_modify).unwrap();
    assert_eq!(summary.kind, ConflictKind::Text);
    assert_eq!(summary.hunk_count, Some(1));
}
