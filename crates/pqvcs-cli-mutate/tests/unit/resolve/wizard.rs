use super::*;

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
fn wizard_tty_handles_multi_sided_conflict_reprompts_without_snapshot_and_prints_summary() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-multi", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let make_body = |tag: &str| -> Vec<u8> {
        let mut s = String::new();
        for i in 1..=25 {
            if i == 2 {
                s.push_str(&format!("{tag}-\x1b[31mctrl\n"));
            } else {
                s.push_str(&format!("{tag}-line-{i}\n"));
            }
        }
        s.into_bytes()
    };
    let side1 = make_body("s1");
    let side2 = make_body("s2");
    let side3 = make_body("s3");
    let base1 = make_body("b1");
    let base2 = make_body("b2");

    let mc = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![
            side(EntryKind::File, store_bytes(&repo, &base1)),
            side(EntryKind::File, store_bytes(&repo, &base2)),
        ],
        adds: vec![
            side(EntryKind::File, store_bytes(&repo, &side1)),
            side(EntryKind::File, store_bytes(&repo, &side2)),
            side(EntryKind::File, store_bytes(&repo, &side3)),
        ],
    };

    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = pqvcs_cli_core::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let cid = repo.store().put(&mc.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"multi.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid,
        },
    );
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    let ops_before = idx.ops().len();
    drop(repo);

    // Add an untracked dirty file so a premature snapshot would record an op.
    fs::write(work.path.join("dirty.txt"), b"uncommitted\n").unwrap();

    // First verify invalid inputs alone (`ours`, `side-99`, `bogus`, then `q`)
    // do not take a snapshot and do not abort the wizard.
    let mut bad_input = Cursor::new(b"ours\nside-99\nbogus\nq\n" as &[u8]);
    let mut bad_out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut bad_input, &mut bad_out, true).unwrap();
    let bad_text = String::from_utf8(bad_out).unwrap();
    assert!(
        bad_text.contains("side-1..=side-3, base-1..=base-2"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("error: cannot select 'ours'"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("error: side 99 is out of range"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("unrecognized action; enter p, side-1..=side-3, base-1..=base-2"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("quit: 0 resolved, 0 skipped\n"),
        "{bad_text}"
    );

    {
        let repo = Repo::open(&work.path, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(
            idx.ops().len(),
            ops_before,
            "invalid wizard side choices must not take a snapshot"
        );
    }

    // Now preview (`p`) and resolve with `side-2`.
    let mut good_input = Cursor::new(b"p\nside-2\n" as &[u8]);
    let mut good_out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut good_input, &mut good_out, true).unwrap();
    let good_text = String::from_utf8(good_out).unwrap();
    assert!(
        good_text.contains("@@ conflict (3 sides, 2 bases) @@\n"),
        "{good_text}"
    );
    assert!(
        good_text.contains("... (15 lines omitted)\n"),
        "{good_text}"
    );
    assert!(good_text.contains("\\x1b[31mctrl\n"), "{good_text}");
    assert!(!good_text.contains('\x1b'), "{good_text}");
    assert!(
        good_text.contains("resolved multi.txt (took side 2)\n"),
        "{good_text}"
    );
    assert!(
        good_text.contains("done: 1 resolved, 0 skipped\n"),
        "{good_text}"
    );
    assert_eq!(fs::read(work.path.join("multi.txt")).unwrap(), side2);
}

#[test]
fn wizard_tty_accepts_base_add_and_numeric_side_inputs() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-multi-inputs", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let make_mc = |tag: &str| MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-b1\n").as_bytes()),
            ),
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-b2\n").as_bytes()),
            ),
        ],
        adds: vec![
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-s1\n").as_bytes()),
            ),
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-s2\n").as_bytes()),
            ),
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-s3\n").as_bytes()),
            ),
        ],
    };
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = pqvcs_cli_core::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let mut flat = BTreeMap::new();
    for (name, tag) in [(b"a.txt".as_slice(), "a"), (b"b.txt", "b"), (b"c.txt", "c")] {
        let cid = repo.store().put(&make_mc(tag).encode().unwrap()).unwrap();
        flat.insert(
            name.to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: cid,
            },
        );
    }
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    drop(repo);

    // a.txt -> base-2, b.txt -> add-2, c.txt -> 3
    let mut input = Cursor::new(b"base-2\nadd-2\n3\n" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("done: 3 resolved, 0 skipped\n"), "{text}");
    assert_eq!(fs::read(work.path.join("a.txt")).unwrap(), b"a-b2\n");
    assert_eq!(fs::read(work.path.join("b.txt")).unwrap(), b"b-s2\n");
    assert_eq!(fs::read(work.path.join("c.txt")).unwrap(), b"c-s3\n");
}

#[test]
fn styled_preview_header_and_wizard_preserve_strip_ansi_parity() {
    use pqvcs_cli_runtime::term::{Presentation, Style, TimeFormat};

    let (work, _keys, _env, plain_ctx) = setup_repo_with_conflicts("wizard-style-parity", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let c = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"ctx1\nours-\x1b[31minj\nctx2\n",
        b"ctx1\nbase-val\nctx2\n",
        b"ctx1\ntheirs-val\nctx2\n",
    );
    let plain_preview = conflict::render_preview(repo.store(), &c, PREVIEW_CONTEXT_LINES).unwrap();
    let colored_preview = interactive::style_preview(&plain_preview, Style::colored());
    assert!(colored_preview.contains("\x1b["), "{colored_preview}");
    assert!(!plain_preview.contains('\x1b'), "{plain_preview}");
    assert_eq!(strip_ansi(&colored_preview), plain_preview);

    let plain_hdr = interactive::format_show_header(
        b"dir/a\x1b[31m.txt",
        "text, merge",
        ", 1 hunk",
        Style::plain(),
    );
    let colored_hdr = interactive::format_show_header(
        b"dir/a\x1b[31m.txt",
        "text, merge",
        ", 1 hunk",
        Style::colored(),
    );
    assert!(colored_hdr.contains("\x1b["), "{colored_hdr}");
    assert_eq!(strip_ansi(&colored_hdr), plain_hdr);

    // Also test full interactive wizard output parity (colored vs plain).
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = pqvcs_cli_core::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let cid = repo.store().put(&c.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid,
        },
    );
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    drop(repo);

    let colored_ctx = plain_ctx.clone().with_presentation(Presentation {
        color: true,
        stderr_color: true,
        pager: false,
        time: TimeFormat::Utc,
        json: false,
        verbosity: pqvcs_cli_runtime::term::Verbosity::Normal,
    });

    let mut in_plain = Cursor::new(b"p\ns\n" as &[u8]);
    let mut out_plain = Vec::new();
    resolve_interactive_in(&plain_ctx, false, &[], &mut in_plain, &mut out_plain, true).unwrap();

    let mut in_colored = Cursor::new(b"p\ns\n" as &[u8]);
    let mut out_colored = Vec::new();
    resolve_interactive_in(
        &colored_ctx,
        false,
        &[],
        &mut in_colored,
        &mut out_colored,
        true,
    )
    .unwrap();

    let plain_str = String::from_utf8(out_plain).unwrap();
    let colored_str = String::from_utf8(out_colored).unwrap();
    assert!(!plain_str.contains('\x1b'), "{plain_str}");
    assert!(colored_str.contains("\x1b["), "{colored_str}");
    assert_eq!(strip_ansi(&colored_str), plain_str);
}
