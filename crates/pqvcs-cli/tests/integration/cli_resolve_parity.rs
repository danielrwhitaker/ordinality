//! CLI integration tests for `ord resolve` flag parity, styled previews, and
//! bounded multi-sided previews.

use pqvcs_cli::ops::record;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree,
    TreeEntry, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::cli_resolve::create_two_text_conflicts;
use pqvcs_cli_test_support::{init_repo, text, with_write_repo, OrdHarness};

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some(next) = chars.next()
                && next == '['
            {
                for seq in chars.by_ref() {
                    if seq.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn resolve_all_without_mergetool_and_revision_notice_flag_parity() {
    let ord = OrdHarness::shared("resolve-flag-parity");
    create_two_text_conflicts(&ord);

    // Without a configured merge tool, `ord resolve --all` routes to interactive
    // mode (which off a TTY prints the conflict list and exits 0, matching bare
    // `ord resolve`).
    let bare = ord
        .command(["resolve"])
        .env_remove("ORD_MERGETOOL")
        .output()
        .unwrap();
    assert_eq!(bare.status.code(), Some(0), "{}", text(&bare.stderr));

    let all_no_tool = ord
        .command(["resolve", "--all"])
        .env_remove("ORD_MERGETOOL")
        .output()
        .unwrap();
    assert_eq!(
        all_no_tool.status.code(),
        Some(0),
        "{}",
        text(&all_no_tool.stderr)
    );
    assert_eq!(text(&all_no_tool.stdout), text(&bare.stdout));

    // `ord resolve -r <REV>` without an action flag prints the conflict list
    // plus an explicit notice explaining interactive mode targets `@`.
    let rev_out = ord.run(["resolve", "-r", "@"]);
    assert_eq!(rev_out.status.code(), Some(0), "{}", text(&rev_out.stderr));
    let rev_stdout = text(&rev_out.stdout);
    assert!(rev_stdout.contains("a.txt [text]"), "{rev_stdout}");
    assert!(rev_stdout.contains("b.txt [text]"), "{rev_stdout}");
    assert!(
        rev_stdout.contains("interactive resolve targets `@` only"),
        "{rev_stdout}"
    );
    assert!(
        rev_stdout.contains("--take")
            && rev_stdout.contains("--show")
            && rev_stdout.contains("--tool"),
        "{rev_stdout}"
    );
}

#[test]
fn resolve_show_styled_and_bounded_multi_sided_parity() {
    let ord = OrdHarness::shared("resolve-show-style-multi");
    init_repo(&ord);

    with_write_repo(&ord, |repo, idx, signer| {
        let store = repo.store();
        let alg = repo.config().hash;
        let put = |b: &[u8]| store_file(store, alg, b, &ChunkerParams::default()).unwrap();

        let make_lines = |prefix: &str, count: usize| -> Vec<u8> {
            let mut s = String::new();
            for i in 1..=count {
                if i == 2 {
                    s.push_str(&format!("{prefix}-\x1b[31minj\n"));
                } else {
                    s.push_str(&format!("{prefix}-line-{i}\n"));
                }
            }
            s.into_bytes()
        };

        let three_term = Conflict {
            origin: ConflictOrigin::Merge,
            current: ConflictSide::entry(EntryKind::File, put(b"c1\nours-\x1b[31mraw\nc2\n")),
            base: ConflictSide::entry(EntryKind::File, put(b"c1\nbase\nc2\n")),
            other: ConflictSide::entry(EntryKind::File, put(b"c1\ntheirs\nc2\n")),
        };
        let multi = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![
                ConflictSide::entry(EntryKind::File, put(&make_lines("b1", 30))),
                ConflictSide::entry(EntryKind::File, put(&make_lines("b2", 30))),
            ],
            adds: vec![
                ConflictSide::entry(EntryKind::File, put(&make_lines("s1", 30))),
                ConflictSide::entry(EntryKind::File, put(&make_lines("s2", 30))),
                ConflictSide::entry(EntryKind::File, put(&make_lines("s3", 30))),
            ],
        };

        let c_id = store.put(&three_term.encode().unwrap()).unwrap();
        let m_id = store.put(&multi.encode().unwrap()).unwrap();
        let tree = Tree::new(vec![
            TreeEntry {
                name: b"multi.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: m_id,
            },
            TreeEntry {
                name: b"three.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: c_id,
            },
        ])
        .unwrap();
        let tree_id = store.put(&tree.encode().unwrap()).unwrap();
        let view = View::decode(&store.get(idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![view.working_copy.clone()],
            predecessors: vec![view.working_copy.clone()],
            tree: tree_id,
            description: vec![],
            time: SystemClock.now(),
        };
        let change_id = store.put(&change.encode().unwrap()).unwrap();
        let next_view = View::new(change_id.clone(), view.branches().to_vec()).unwrap();
        record(
            repo,
            idx,
            signer,
            op_type::RESTORE,
            &next_view,
            &[change_id],
            None,
        )
        .unwrap();
    });

    let plain = ord.run(["--color=never", "resolve", "--show", "--all"]);
    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    let plain_out = text(&plain.stdout);

    let colored = ord.run(["--color=always", "resolve", "--show", "--all"]);
    assert_eq!(colored.status.code(), Some(0), "{}", text(&colored.stderr));
    let colored_out = text(&colored.stdout);

    assert!(!plain_out.contains('\x1b'), "{plain_out}");
    assert!(colored_out.contains("\x1b["), "{colored_out}");
    assert_eq!(strip_ansi(&colored_out), plain_out);

    // Bounded multi-sided output with line numbers, hunk headers, and escaped controls.
    assert!(
        plain_out.contains("@@ conflict (3 sides, 2 bases) @@\n"),
        "{plain_out}"
    );
    assert!(
        plain_out.contains("... (20 lines omitted)\n"),
        "{plain_out}"
    );
    assert!(!plain_out.contains("s1-line-15\n"), "{plain_out}");
    assert!(plain_out.contains("@@ lines "), "{plain_out}");
    assert!(plain_out.contains(" | <<<<<<< ours\n"), "{plain_out}");
    assert!(plain_out.contains("\\x1b[31mraw\n"), "{plain_out}");
    assert!(plain_out.contains("\\x1b[31minj\n"), "{plain_out}");
}

#[test]
fn resolve_invalid_tool_fails_fast_without_history_mutation_and_all_unconfigured_falls_back() {
    let ord = OrdHarness::new("resolve-fast-fail-and-fallback");
    create_two_text_conflicts(&ord);

    // Create an unsaved working-copy file so a snapshot would mutate `.ord/oplog`.
    std::fs::write(ord.work().join("unsaved.txt"), b"dirty\n").unwrap();
    let oplog_before = std::fs::read(ord.work().join(".ord").join("oplog")).unwrap();

    // Invalid explicit `--tool` must fail fast before snapshotting (zero history mutation).
    let invalid_tool = ord
        .command(["resolve", "--tool", "no_such_merge_tool", "--all"])
        .env_remove("ORD_MERGETOOL")
        .output()
        .unwrap();
    assert_eq!(
        invalid_tool.status.code(),
        Some(1),
        "expected invalid tool to fail:\nstdout: {}\nstderr: {}",
        text(&invalid_tool.stdout),
        text(&invalid_tool.stderr),
    );
    let oplog_after = std::fs::read(ord.work().join(".ord").join("oplog")).unwrap();
    assert_eq!(
        oplog_before, oplog_after,
        "invalid --tool must fail before snapshotting or mutating .ord/oplog"
    );

    // `ord resolve --all -r @` with no merge tool configured must drop the opened
    // repository handle cleanly and fall through to render_conflict_list without deadlocking.
    let fallback_rev = ord
        .command(["resolve", "--all", "-r", "@"])
        .env_remove("ORD_MERGETOOL")
        .output()
        .unwrap();
    assert_eq!(
        fallback_rev.status.code(),
        Some(0),
        "expected unconfigured --all -r @ to fall back cleanly:\nstdout: {}\nstderr: {}",
        text(&fallback_rev.stdout),
        text(&fallback_rev.stderr),
    );
    let fallback_out = text(&fallback_rev.stdout);
    assert!(fallback_out.contains("a.txt [text]"), "{fallback_out}");
    assert!(
        fallback_out.contains("interactive resolve targets `@` only"),
        "{fallback_out}"
    );
}
