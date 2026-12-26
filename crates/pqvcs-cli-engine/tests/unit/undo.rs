use pqvcs_cli_core::error::CliError;
use pqvcs_cli_engine::commands::dry_run::render_dry_run_preview;
use pqvcs_cli_engine::commands::integrate::after_snapshot;
use pqvcs_cli_engine::commands::save::id_prefix;
use pqvcs_cli_engine::commands::undo::render_undo_done;
use pqvcs_cli_engine::wc::checkout;
use pqvcs_cli_runtime::term::Style;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use pqvcs_kernel::hash::HashAlgorithm;

#[test]
fn failure_after_a_snapshot_names_it() {
    let snapshot = ObjectId::of_encoded(HashAlgorithm::Sha384, b"snapshot");
    let error = after_snapshot(Some(&snapshot), CliError::NothingToUndo);
    match error {
        CliError::RecordedThenFailed { op, source } => {
            assert_eq!(op, id_prefix(&snapshot));
            assert!(matches!(*source, CliError::NothingToUndo));
        }
        other => panic!("expected RecordedThenFailed, got {other:?}"),
    }
}

#[test]
fn failure_without_a_snapshot_is_unchanged() {
    let error = after_snapshot(None, CliError::NothingToUndo);
    assert!(matches!(error, CliError::NothingToUndo));
}

#[test]
fn undo_dry_run_skips_untouched_sibling_directories() {
    use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::store::MemoryStore;

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: std::cell::RefCell<Vec<ObjectId>>,
    }

    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |s: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: s.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let put_tree = |entries: Vec<TreeEntry>| {
        store
            .put(&Tree::new(entries).unwrap().encode().unwrap())
            .unwrap()
    };

    let untouched = put_tree(vec![TreeEntry {
        name: b"keep.txt".to_vec(),
        kind: EntryKind::File,
        target: blob(b"keep"),
    }]);
    let touched_from = put_tree(vec![
        TreeEntry {
            name: b"edit.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"v2"),
        },
        TreeEntry {
            name: b"added.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"added"),
        },
    ]);
    let touched_to = put_tree(vec![
        TreeEntry {
            name: b"edit.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"v1"),
        },
        TreeEntry {
            name: b"removed.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"removed"),
        },
    ]);
    let from_root = put_tree(vec![
        TreeEntry {
            name: b"touched".to_vec(),
            kind: EntryKind::Directory,
            target: touched_from,
        },
        TreeEntry {
            name: b"untouched".to_vec(),
            kind: EntryKind::Directory,
            target: untouched.clone(),
        },
    ]);
    let to_root = put_tree(vec![
        TreeEntry {
            name: b"touched".to_vec(),
            kind: EntryKind::Directory,
            target: touched_to,
        },
        TreeEntry {
            name: b"untouched".to_vec(),
            kind: EntryKind::Directory,
            target: untouched.clone(),
        },
    ]);

    let counting = CountingStore {
        inner: &store,
        gets: std::cell::RefCell::new(Vec::new()),
    };
    let rendered = render_dry_run_preview(
        &counting,
        "would undo test",
        &from_root,
        &to_root,
        Style::plain(),
    )
    .unwrap();
    assert_eq!(
        rendered,
        "would undo test\n\
         remove touched/added.txt\n\
         revert touched/edit.txt\n\
         restore touched/removed.txt\n\
         3 paths to change: 1 revert, 1 remove, 1 restore\n"
    );
    assert!(
        !counting.gets.borrow().contains(&untouched),
        "untouched sibling directory must not be decoded during undo --dry-run"
    );

    let colored = render_dry_run_preview(
        &store,
        "would undo test",
        &from_root,
        &to_root,
        Style::colored(),
    )
    .unwrap();
    assert!(
        colored.contains("\x1b["),
        "expected ANSI escapes: {colored}"
    );
    assert_eq!(strip_ansi(&colored), rendered);
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for ch in chars.by_ref() {
                if ch == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn render_undo_done_formats_counts_and_all_checkout_notices() {
    use pqvcs_kernel::history::ChangeId;

    let rescue_op = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rescue-op");
    let rescue_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rescue-rev");
    let rescue_change = ChangeId([0xab; 16]);
    let rescue_prefix: String = rescue_change.render().chars().take(8).collect();

    let report = checkout::CheckoutReport {
        rescued: vec![rescue_rev.clone()],
        rescues: vec![checkout::Rescue {
            op: rescue_op,
            revision: rescue_rev,
            change: rescue_change,
            paths: vec![b"dirty.txt".to_vec(), b"other.txt".to_vec()],
        }],
        unmaterialized: vec![b"bad\npath.txt".to_vec()],
        pending: vec![b"locked.txt".to_vec()],
        written: vec![b"a.txt".to_vec(), b"b.txt".to_vec()],
        removed: vec![b"c.txt".to_vec()],
        left: vec![b"left\x1bfile.txt".to_vec()],
    };

    let plain = render_undo_done(
        "undid",
        "sha384:0123456789ab",
        "snapshot",
        &report,
        Style::plain(),
    );
    assert_eq!(
        plain,
        format!(
            "undid sha384:0123456789ab (snapshot)\n\
             3 paths changed: 2 written, 1 removed\n\
             rescued 2 files into {rescue_prefix}\n\
             unmaterialized bad\\x0apath.txt\n\
             pending locked.txt\n\
             left left\\x1bfile.txt\n"
        )
    );
    assert!(!plain.contains('\x1b'), "plain output must have no ANSI");

    let colored = render_undo_done(
        "undid",
        "sha384:0123456789ab",
        "snapshot",
        &report,
        Style::colored(),
    );
    assert!(
        colored.contains("\x1b["),
        "expected ANSI escapes: {colored}"
    );
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn render_undo_done_handles_zero_changes_and_redo_action() {
    let report = checkout::CheckoutReport::default();
    let plain = render_undo_done(
        "redid",
        "sha384:fedcba987654",
        "save",
        &report,
        Style::plain(),
    );
    assert_eq!(
        plain,
        "redid sha384:fedcba987654 (save)\nno working-copy path changes\n"
    );
    let colored = render_undo_done(
        "redid",
        "sha384:fedcba987654",
        "save",
        &report,
        Style::colored(),
    );
    assert!(colored.contains("\x1b["));
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn redo_target_label_resolves_original_and_falls_back_cleanly() {
    use std::collections::HashMap;

    use pqvcs_kernel::crypto::KeyId;

    use pqvcs_cli_core::ops::IndexedOp;
    use pqvcs_cli_engine::commands::undo::redo_target_label_with;

    let make_op =
        |position: usize, tag: &[u8], op_type: u64, second_input: Option<ObjectId>| IndexedOp {
            position,
            op_id: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
            signer: KeyId([0u8; 48]),
            op_type,
            run: None,
            input_view: Some(ObjectId::of_encoded(HashAlgorithm::Sha384, b"in")),
            second_input,
            output_view: ObjectId::of_encoded(HashAlgorithm::Sha384, b"out"),
            created: Vec::new(),
            client_time: 0,
            undone: false,
        };

    let save_op = make_op(1, b"save-op", op_type::SAVE, None);
    let undo_of_save = make_op(2, b"undo-save", op_type::UNDO, Some(save_op.op_id.clone()));
    let undo_without_second = make_op(3, b"undo-none", op_type::UNDO, None);
    let undo_unknown = make_op(
        4,
        b"undo-unknown",
        op_type::UNDO,
        Some(ObjectId::of_encoded(HashAlgorithm::Sha384, b"missing")),
    );
    let nested_undo = make_op(
        5,
        b"nested-undo",
        op_type::UNDO,
        Some(undo_of_save.op_id.clone()),
    );

    let ops: HashMap<ObjectId, &IndexedOp> = [
        (save_op.op_id.clone(), &save_op),
        (undo_of_save.op_id.clone(), &undo_of_save),
        (undo_without_second.op_id.clone(), &undo_without_second),
        (undo_unknown.op_id.clone(), &undo_unknown),
        (nested_undo.op_id.clone(), &nested_undo),
    ]
    .into_iter()
    .collect();
    let lookup = |id: &ObjectId| ops.get(id).copied();

    assert_eq!(
        redo_target_label_with(lookup, &undo_of_save),
        (id_prefix(&save_op.op_id), "save".to_owned())
    );
    assert_eq!(
        redo_target_label_with(lookup, &undo_without_second),
        (id_prefix(&undo_without_second.op_id), "undo".to_owned())
    );
    assert_eq!(
        redo_target_label_with(lookup, &undo_unknown),
        (id_prefix(&undo_unknown.op_id), "undo".to_owned())
    );
    assert_eq!(
        redo_target_label_with(lookup, &nested_undo),
        (id_prefix(&nested_undo.op_id), "undo".to_owned())
    );
}
