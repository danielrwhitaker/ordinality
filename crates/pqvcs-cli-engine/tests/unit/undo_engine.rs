use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_engine::commands::undo_engine::apply_shape;
use pqvcs_cli_engine::commands::undo_engine::descendant_prefix;
use pqvcs_cli_engine::commands::undo_engine::next_collision;
use pqvcs_cli_engine::commands::undo_engine::preview::{build_plan_diffs, confirm_in};
use pqvcs_cli_engine::commands::undo_engine::preview::{render_preview, PlanDiffCache};
use pqvcs_cli_engine::commands::undo_engine::shape_entry;
use pqvcs_cli_engine::commands::undo_engine::Action;
use pqvcs_cli_engine::commands::undo_engine::FlatTree;
use pqvcs_cli_engine::commands::undo_engine::Plan;
use pqvcs_cli_engine::wc::tree::build_tree;
use pqvcs_cli_engine::wc::tree::TreeCache;
use pqvcs_cli_runtime::term::Style;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::collections::BTreeMap;

use std::io;

use pqvcs_cli_engine::commands::diff_core::DiffChangeKind;

#[test]
fn terminal_decline_does_not_authorize() {
    let store = pqvcs_kernel::store::MemoryStore::new(pqvcs_kernel::hash::HashAlgorithm::Sha384);
    let mut cache = PlanDiffCache::new(&store, &[]);
    let mut input = io::Cursor::new(b"n\n".to_vec());
    let mut output = Vec::new();
    let confirmed = confirm_in(
        &mut input,
        &mut output,
        true,
        false,
        &mut cache,
        Style::plain(),
    )
    .unwrap();
    assert!(!confirmed);
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("Undo these changes? [y/N/d/s]"));
    assert!(text.contains("not undoing; no changes applied"));
}

#[test]
fn terminal_yes_authorizes() {
    let store = pqvcs_kernel::store::MemoryStore::new(pqvcs_kernel::hash::HashAlgorithm::Sha384);
    let mut cache = PlanDiffCache::new(&store, &[]);
    let mut input = io::Cursor::new(b"yes\n".to_vec());
    let mut output = Vec::new();
    assert!(confirm_in(
        &mut input,
        &mut output,
        true,
        false,
        &mut cache,
        Style::plain()
    )
    .unwrap());
}

#[test]
fn off_terminal_requires_the_flag() {
    let store = pqvcs_kernel::store::MemoryStore::new(pqvcs_kernel::hash::HashAlgorithm::Sha384);
    let mut cache = PlanDiffCache::new(&store, &[]);
    let mut input = io::Cursor::new(Vec::new());
    let mut output = Vec::new();
    assert!(matches!(
        confirm_in(
            &mut input,
            &mut output,
            false,
            false,
            &mut cache,
            Style::plain()
        ),
        Err(CliError::NeedsYes)
    ));
    assert!(confirm_in(
        &mut input,
        &mut output,
        false,
        true,
        &mut cache,
        Style::plain()
    )
    .unwrap());
}

#[test]
fn preview_escapes_paths_and_totals_actions() {
    let id = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"x");
    let entry = Entry {
        kind: EntryKind::File,
        target: id,
    };
    let plans = vec![
        Plan {
            path: b"add".to_vec(),
            action: Action::Remove,
            before: None,
            after: Some(entry.clone()),
            current: Some(entry.clone()),
            merged: None,
        },
        Plan {
            path: b"bad\nname".to_vec(),
            action: Action::Conflict,
            before: Some(entry.clone()),
            after: Some(entry.clone()),
            current: Some(entry),
            merged: None,
        },
    ];
    let text = render_preview(&plans, Style::plain());
    assert!(!text.contains('\x1b'));
    assert!(text.contains("remove add\n"));
    assert!(text.contains("conflict bad\\x0aname\n"));
    assert!(text.contains("2 paths to undo: 0 revert, 1 remove, 0 restore, 1 conflict\n"));
}

#[test]
fn preview_includes_merge_action_and_count() {
    let id = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"x");
    let entry = Entry {
        kind: EntryKind::File,
        target: id,
    };
    let plans = vec![Plan {
        path: b"auto.txt".to_vec(),
        action: Action::Merge,
        before: Some(entry.clone()),
        after: Some(entry.clone()),
        current: Some(entry),
        merged: Some(b"merged\n".to_vec()),
    }];
    let text = render_preview(&plans, Style::plain());
    assert!(!text.contains('\x1b'));
    assert!(text.contains("merge auto.txt\n"));
    assert!(text.contains("1 path to undo: 0 revert, 0 remove, 0 restore, 1 merge, 0 conflict\n"));
}

#[test]
fn collapse_collisions_matches_flat_oracle() {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;

    fn flat_next_collision(current_flat: &FlatTree, plans: &[Plan]) -> Option<Vec<u8>> {
        let mut tentative = current_flat.clone();
        for plan in plans {
            let owns_subtree = plan.action == Action::Conflict
                && plan
                    .current
                    .as_ref()
                    .is_some_and(|entry| entry.kind == EntryKind::Directory);
            if owns_subtree {
                apply_shape(&mut tentative, &plan.path, shape_entry(plan));
            } else {
                match shape_entry(plan) {
                    Some(entry) => {
                        tentative.insert(plan.path.clone(), entry);
                    }
                    None => {
                        tentative.remove(&plan.path);
                    }
                }
            }
        }
        tentative
            .keys()
            .filter(|path| {
                let prefix = descendant_prefix(path);
                tentative
                    .range((
                        std::ops::Bound::Included(prefix.clone()),
                        std::ops::Bound::Unbounded,
                    ))
                    .next()
                    .is_some_and(|(other, _)| other.starts_with(&prefix))
            })
            .min()
            .cloned()
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let file = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        Entry {
            kind: EntryKind::File,
            target: store.put(&obj.encode().unwrap()).unwrap(),
        }
    };

    let mut current_flat = BTreeMap::new();
    current_flat.insert(b"dir_a/x.txt".to_vec(), file(b"x"));
    current_flat.insert(b"dir_a/y.txt".to_vec(), file(b"y"));
    current_flat.insert(b"file_b".to_vec(), file(b"fb"));
    current_flat.insert(b"untouched/u.txt".to_vec(), file(b"u"));
    let current_tree = build_tree(&store, &current_flat).unwrap();

    let cases: Vec<Vec<Plan>> = vec![
        // Case 1(b): restore file over non-empty directory with partial removal
        vec![
            Plan {
                path: b"dir_a".to_vec(),
                action: Action::Restore,
                before: Some(file(b"before-a")),
                after: None,
                current: None,
                merged: None,
            },
            Plan {
                path: b"dir_a/x.txt".to_vec(),
                action: Action::Remove,
                before: None,
                after: Some(file(b"x")),
                current: Some(file(b"x")),
                merged: None,
            },
        ],
        // Case 1(b) no collision: all descendants removed
        vec![
            Plan {
                path: b"dir_a".to_vec(),
                action: Action::Restore,
                before: Some(file(b"before-a")),
                after: None,
                current: None,
                merged: None,
            },
            Plan {
                path: b"dir_a/x.txt".to_vec(),
                action: Action::Remove,
                before: None,
                after: Some(file(b"x")),
                current: Some(file(b"x")),
                merged: None,
            },
            Plan {
                path: b"dir_a/y.txt".to_vec(),
                action: Action::Remove,
                before: None,
                after: Some(file(b"y")),
                current: Some(file(b"y")),
                merged: None,
            },
        ],
        // Case 2: restore child under existing file
        vec![Plan {
            path: b"file_b/child.txt".to_vec(),
            action: Action::Restore,
            before: Some(file(b"child")),
            after: None,
            current: None,
            merged: None,
        }],
        // Case 2 no collision: existing file removed
        vec![
            Plan {
                path: b"file_b".to_vec(),
                action: Action::Remove,
                before: None,
                after: Some(file(b"fb")),
                current: Some(file(b"fb")),
                merged: None,
            },
            Plan {
                path: b"file_b/child.txt".to_vec(),
                action: Action::Restore,
                before: Some(file(b"child")),
                after: None,
                current: None,
                merged: None,
            },
        ],
        // owns_subtree conflict covers current descendants without colliding
        vec![Plan {
            path: b"dir_a".to_vec(),
            action: Action::Conflict,
            before: Some(file(b"before-a")),
            after: None,
            current: Some(Entry {
                kind: EntryKind::Directory,
                target: current_tree.clone(),
            }),
            merged: None,
        }],
        // Case 1(a): owns_subtree conflict plus planned descendant still collides at dir_a
        vec![
            Plan {
                path: b"dir_a".to_vec(),
                action: Action::Conflict,
                before: Some(file(b"before-a")),
                after: None,
                current: Some(Entry {
                    kind: EntryKind::Directory,
                    target: current_tree.clone(),
                }),
                merged: None,
            },
            Plan {
                path: b"dir_a/z.txt".to_vec(),
                action: Action::Restore,
                before: Some(file(b"z")),
                after: None,
                current: None,
                merged: None,
            },
        ],
    ];

    let mut cache = TreeCache::new(&store);
    for (i, plans) in cases.iter().enumerate() {
        let expected = flat_next_collision(&current_flat, plans);
        let actual = next_collision(&mut cache, plans, &current_tree).unwrap();
        assert_eq!(actual, expected, "mismatch on collision case {i}");
    }
}

#[test]
fn preview_applies_semantic_styles_and_escapes_paths_first() {
    let id = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"x");
    let entry = Entry {
        kind: EntryKind::File,
        target: id,
    };
    let plans = vec![
        Plan {
            path: b"rev.txt".to_vec(),
            action: Action::Revert,
            before: Some(entry.clone()),
            after: Some(entry.clone()),
            current: Some(entry.clone()),
            merged: None,
        },
        Plan {
            path: b"rem.txt".to_vec(),
            action: Action::Remove,
            before: None,
            after: Some(entry.clone()),
            current: Some(entry.clone()),
            merged: None,
        },
        Plan {
            path: b"res.txt".to_vec(),
            action: Action::Restore,
            before: Some(entry.clone()),
            after: None,
            current: None,
            merged: None,
        },
        Plan {
            path: b"mrg.txt".to_vec(),
            action: Action::Merge,
            before: Some(entry.clone()),
            after: Some(entry.clone()),
            current: Some(entry.clone()),
            merged: Some(b"merged\n".to_vec()),
        },
        Plan {
            path: b"bad\x1b[31m.txt".to_vec(),
            action: Action::Conflict,
            before: Some(entry.clone()),
            after: Some(entry.clone()),
            current: Some(entry.clone()),
            merged: None,
        },
    ];
    let styled = render_preview(&plans, Style::colored());
    assert!(styled.contains(&format!(
        "{} rev.txt\n",
        Style::colored().modified("revert")
    )));
    assert!(styled.contains(&format!("{} rem.txt\n", Style::colored().deleted("remove"))));
    assert!(styled.contains(&format!("{} res.txt\n", Style::colored().added("restore"))));
    assert!(styled.contains(&format!(
        "{} mrg.txt\n",
        Style::colored().branch_badge("merge")
    )));
    assert!(styled.contains(&format!(
        "{} bad\\x1b[31m.txt\n",
        Style::colored().conflict("conflict")
    )));

    let refuse_plans = vec![Plan {
        path: b"existing.txt".to_vec(),
        action: Action::Refuse,
        before: Some(entry.clone()),
        after: Some(entry.clone()),
        current: Some(entry),
        merged: None,
    }];
    let refused_styled = render_preview(&refuse_plans, Style::colored());
    assert!(refused_styled.contains(&format!(
        "{} existing.txt:",
        Style::colored().conflict("refusing")
    )));
    let refused_plain = render_preview(&refuse_plans, Style::plain());
    assert!(!refused_plain.contains('\x1b'));
    assert!(refused_plain.contains("refusing existing.txt:"));
}

#[test]
fn confirm_in_loops_on_stat_and_diff_and_declines_on_eof() {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put = |data: &[u8]| {
        let id = store_file(
            &store,
            HashAlgorithm::Sha384,
            data,
            &ChunkerParams::default(),
        )
        .unwrap();
        Entry {
            kind: EntryKind::File,
            target: id,
        }
    };
    let plans = vec![Plan {
        path: b"hello.txt".to_vec(),
        action: Action::Revert,
        before: Some(put(b"before\n")),
        after: Some(put(b"after\n")),
        current: Some(put(b"after\n")),
        merged: None,
    }];

    // Interactive `s` -> `d` -> `y`
    let mut cache = PlanDiffCache::new(&store, &plans);
    let mut input = io::Cursor::new(b"s\nd\ny\n".to_vec());
    let mut output = Vec::new();
    let accepted = confirm_in(
        &mut input,
        &mut output,
        true,
        false,
        &mut cache,
        Style::plain(),
    )
    .unwrap();
    assert!(accepted);
    let text = String::from_utf8(output).unwrap();
    assert_eq!(text.matches("Undo these changes? [y/N/d/s] ").count(), 3);
    assert!(text.contains("M hello.txt  +1 -1 +-\n"), "{text}");
    assert!(
        text.contains("1 file changed, 1 insertion(+), 1 deletion(-)\n"),
        "{text}"
    );
    assert!(
        text.contains("diff --ord a/hello.txt b/hello.txt\n"),
        "{text}"
    );
    assert!(text.contains("-after\n+before\n"), "{text}");

    // Interactive `stat` -> `diff` -> EOF (must not loop infinitely)
    let mut cache_eof = PlanDiffCache::new(&store, &plans);
    let mut input_eof = io::Cursor::new(b"stat\ndiff\n".to_vec());
    let mut output_eof = Vec::new();
    let accepted_eof = confirm_in(
        &mut input_eof,
        &mut output_eof,
        true,
        false,
        &mut cache_eof,
        Style::plain(),
    )
    .unwrap();
    assert!(!accepted_eof);
    let text_eof = String::from_utf8(output_eof).unwrap();
    assert_eq!(
        text_eof.matches("Undo these changes? [y/N/d/s] ").count(),
        3
    );
    assert!(
        text_eof.contains("not undoing; no changes applied\n"),
        "{text_eof}"
    );
}

#[test]
fn build_plan_diffs_handles_merge_in_memory_without_store_writes() {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;

    struct ReadOnlyStore<'a>(&'a dyn ObjectStore);

    impl ObjectStore for ReadOnlyStore<'_> {
        fn put(&self, _encoded: &[u8]) -> Result<ObjectId, KernelError> {
            panic!("build_plan_diffs must not write to the object store");
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.0.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.0.contains(id)
        }
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let current_id = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"agent1\nkeep\nuser3\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let current = Entry {
        kind: EntryKind::File,
        target: current_id,
    };
    let plans = vec![Plan {
        path: b"notes.txt".to_vec(),
        action: Action::Merge,
        before: None,
        after: None,
        current: Some(current),
        merged: Some(b"before1\nkeep\nuser3\n".to_vec()),
    }];

    let ro = ReadOnlyStore(&store);
    let diffs = build_plan_diffs(&ro, &plans, true).unwrap();
    assert_eq!(diffs.len(), 1);
    assert_eq!(diffs[0].change, DiffChangeKind::Modified);
    assert_eq!(diffs[0].insertions, Some(1));
    assert_eq!(diffs[0].deletions, Some(1));
    let patch = diffs[0].patch.as_deref().unwrap();
    assert!(
        patch.contains("diff --ord a/notes.txt b/notes.txt\n"),
        "{patch}"
    );
    assert!(patch.contains("-agent1\n+before1\n"), "{patch}");
}
