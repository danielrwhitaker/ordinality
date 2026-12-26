use pqvcs_cli_engine::commands::save::branch::{branch_to_move, SyncPointBranch};
use pqvcs_cli_engine::commands::save::format::format_save_confirmation;
use pqvcs_cli_engine::commands::save::template::TreeDiffSummary;
use pqvcs_cli_engine::commands::save::template::{
    build_verbose_diff, diff_trees, save_editor_template, ParentDisplay, SaveTemplateContext,
    TargetBranchDisplay,
};
use pqvcs_cli_engine::commands::save::CHANGE_PREFIX_CHARS;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree};
use pqvcs_kernel::history::{ChangeId, View};
use pqvcs_kernel::store::ObjectStore;

use std::path::Path;

use pqvcs_cli_core::helpers::strip_repo_prefix;
use pqvcs_cli_engine::commands::save::template::draft_recovery_hint;
use pqvcs_cli_engine::wc::tree::EmptyDirs;
use pqvcs_cli_runtime::term::Style;

#[test]
fn strip_repo_prefix_verifies_root_identity() {
    let f = pqvcs_cli_core::ops::test_support::fixture();
    let base = f.repo.root();
    let repo_root = base.join("Repo");
    std::fs::create_dir(&repo_root).unwrap();

    let same_case = repo_root.join("a.txt");
    assert_eq!(
        strip_repo_prefix(&same_case, &repo_root, false),
        Some(Path::new("a.txt"))
    );

    let other_case_root = base.join("repo");
    let other_case_file = other_case_root.join("a.txt");
    let same_dir = std::fs::canonicalize(&other_case_root)
        .ok()
        .zip(std::fs::canonicalize(&repo_root).ok())
        .is_some_and(|(a, b)| a == b);
    if same_dir {
        assert_eq!(
            strip_repo_prefix(&other_case_file, &repo_root, true),
            Some(Path::new("a.txt"))
        );
        assert_eq!(strip_repo_prefix(&other_case_file, &repo_root, false), None);
    } else {
        std::fs::create_dir(&other_case_root).unwrap();
        assert_eq!(strip_repo_prefix(&other_case_root, &repo_root, true), None);
        assert_eq!(strip_repo_prefix(&other_case_file, &repo_root, true), None);
    }
}

fn branch_view(entries: &[(&[u8], u8)]) -> View {
    use pqvcs_kernel::hash::HashAlgorithm;

    let id = |tag: u8| ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag]);
    let branches = entries
        .iter()
        .map(|(name, tag)| (name.to_vec(), id(*tag)))
        .collect();
    View::new(id(99), branches).unwrap()
}

fn branch_id(tag: u8) -> ObjectId {
    use pqvcs_kernel::hash::HashAlgorithm;

    ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag])
}

#[test]
fn save_prefers_an_attached_branch_at_the_parent() {
    let view = branch_view(&[(b"main", 1), (b"topic", 1)]);
    assert_eq!(
        branch_to_move(
            &view,
            Some(&branch_id(1)),
            &SyncPointBranch::Attached {
                name: b"topic".to_vec(),
                fallback_to_main: true,
            }
        ),
        Some(b"topic".to_vec())
    );
}

#[test]
fn save_falls_back_to_main_when_the_attached_branch_is_not_at_the_parent() {
    let view = branch_view(&[(b"main", 1), (b"topic", 2)]);
    assert_eq!(
        branch_to_move(
            &view,
            Some(&branch_id(1)),
            &SyncPointBranch::Attached {
                name: b"topic".to_vec(),
                fallback_to_main: true,
            }
        ),
        Some(b"main".to_vec())
    );
    assert_eq!(
        branch_to_move(
            &view,
            Some(&branch_id(1)),
            &SyncPointBranch::Attached {
                name: b"topic".to_vec(),
                fallback_to_main: false,
            }
        ),
        None
    );
}

#[test]
fn save_keeps_the_main_rule_for_default_main_and_leaves_main_unchanged_when_detached() {
    let view = branch_view(&[(b"main", 1)]);
    assert_eq!(
        branch_to_move(&view, Some(&branch_id(1)), &SyncPointBranch::DefaultMain),
        Some(b"main".to_vec())
    );
    assert_eq!(
        branch_to_move(&view, Some(&branch_id(2)), &SyncPointBranch::DefaultMain),
        None
    );
    assert_eq!(
        branch_to_move(
            &view,
            Some(&branch_id(1)),
            &SyncPointBranch::Attached {
                name: b"topic".to_vec(),
                fallback_to_main: true,
            }
        ),
        Some(b"main".to_vec())
    );
    assert_eq!(
        branch_to_move(&view, Some(&branch_id(1)), &SyncPointBranch::Detached),
        None
    );
    assert_eq!(
        branch_to_move(&branch_view(&[]), None, &SyncPointBranch::Detached),
        None
    );
}

#[test]
fn diff_trees_matches_flatten_oracle_for_added_modified_deleted_and_empty_dirs() {
    use std::collections::BTreeMap;

    use pqvcs_kernel::history::EntryKind;

    use pqvcs_cli_engine::wc::state::Entry;
    use pqvcs_cli_engine::wc::tree::{build_tree, flatten};

    let f = pqvcs_cli_core::ops::test_support::fixture();
    let store = f.repo.store();
    let blob = |data: &[u8]| {
        let mut enc = pqvcs_kernel::encoding::Encoder::new(pqvcs_kernel::encoding::DomainTag::BLOB);
        enc.bytes(data);
        store.put(&enc.finish().unwrap()).unwrap()
    };
    let empty_tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let file = |data: &[u8]| Entry {
        kind: EntryKind::File,
        target: blob(data),
    };
    let empty_dir = Entry {
        kind: EntryKind::Directory,
        target: empty_tree.clone(),
    };

    let mut old_map = BTreeMap::new();
    old_map.insert(b"unchanged/a.txt".to_vec(), file(b"same"));
    old_map.insert(b"dir/mod.txt".to_vec(), file(b"v1"));
    old_map.insert(b"dir/del.txt".to_vec(), file(b"gone"));
    old_map.insert(b"empty_old".to_vec(), empty_dir.clone());
    let old_root = build_tree(store, &old_map).unwrap();

    let mut new_map = BTreeMap::new();
    new_map.insert(b"unchanged/a.txt".to_vec(), file(b"same"));
    new_map.insert(b"dir/mod.txt".to_vec(), file(b"v2"));
    new_map.insert(b"dir/add.txt".to_vec(), file(b"new"));
    new_map.insert(b"empty_new".to_vec(), empty_dir);
    let new_root = build_tree(store, &new_map).unwrap();

    let oracle = |parent: Option<&ObjectId>, current: &ObjectId| {
        let p_tree = match parent {
            Some(id) => Tree::decode(&store.get(id).unwrap()).unwrap(),
            None => Tree::empty(),
        };
        let c_tree = Tree::decode(&store.get(current).unwrap()).unwrap();
        let mut p_flat = BTreeMap::new();
        flatten(store, &p_tree, &mut p_flat, None, EmptyDirs::Omit).unwrap();
        let mut c_flat = BTreeMap::new();
        flatten(store, &c_tree, &mut c_flat, None, EmptyDirs::Omit).unwrap();
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();
        for (path, cur) in &c_flat {
            match p_flat.get(path) {
                None => added.push(path.clone()),
                Some(prev) if prev != cur => modified.push(path.clone()),
                Some(_) => {}
            }
        }
        for path in p_flat.keys() {
            if !c_flat.contains_key(path) {
                deleted.push(path.clone());
            }
        }
        (added, modified, deleted)
    };

    let diff = diff_trees(store, Some(&old_root), &new_root, &empty_tree).unwrap();
    let (exp_add, exp_mod, exp_del) = oracle(Some(&old_root), &new_root);
    assert_eq!(diff.added, exp_add);
    assert_eq!(diff.modified, exp_mod);
    assert_eq!(diff.deleted, exp_del);
    assert_eq!(diff.added, vec![b"dir/add.txt".to_vec()]);
    assert_eq!(diff.modified, vec![b"dir/mod.txt".to_vec()]);
    assert_eq!(diff.deleted, vec![b"dir/del.txt".to_vec()]);

    // Initial commit (parent = None)
    let init_diff = diff_trees(store, None, &new_root, &empty_tree).unwrap();
    let (exp_add, exp_mod, exp_del) = oracle(None, &new_root);
    assert_eq!(init_diff.added, exp_add);
    assert_eq!(init_diff.modified, exp_mod);
    assert_eq!(init_diff.deleted, exp_del);
}

#[test]
fn save_editor_template_prefills_description_and_renders_branch_and_parent_headers() {
    let diff = TreeDiffSummary {
        added: vec![b"added.txt".to_vec()],
        modified: vec![b"mod.txt".to_vec()],
        deleted: vec![b"del.txt".to_vec()],
    };
    let parent_change = Change {
        id: ChangeId([0xab; 16]),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: branch_id(1),
        description: b"parent subject\n\nmore details".to_vec(),
        time: 0,
    };
    let parent = ParentDisplay::from_change(&parent_change);
    let expected_parent_id: String = parent_change
        .id
        .render()
        .chars()
        .take(CHANGE_PREFIX_CHARS)
        .collect();

    let rendered = save_editor_template(&SaveTemplateContext {
        diff: &diff,
        existing_description: b"existing draft \xff\n",
        target_branch: TargetBranchDisplay::Branch(b"feature/test"),
        parent: Some(parent),
        verbose_diff: None,
    });

    assert!(
        rendered.starts_with("existing draft \u{FFFD}\n\n# Please enter"),
        "{rendered}"
    );
    assert!(
        rendered.contains("# Target branch: feature/test\n"),
        "{rendered}"
    );
    assert!(
        rendered.contains(&format!("# Parent: {expected_parent_id} parent subject\n")),
        "{rendered}"
    );
    assert!(rendered.contains("#   A added.txt\n"), "{rendered}");
    assert!(rendered.contains("#   M mod.txt\n"), "{rendered}");
    assert!(rendered.contains("#   D del.txt\n"), "{rendered}");
    assert!(
        !rendered.contains(pqvcs_cli_engine::commands::editor::SCISSOR_LINE),
        "{rendered}"
    );
}

#[test]
fn save_editor_template_handles_root_parent_detached_branch_and_verbose_diff() {
    let empty_diff = TreeDiffSummary {
        added: Vec::new(),
        modified: Vec::new(),
        deleted: Vec::new(),
    };
    let rendered = save_editor_template(&SaveTemplateContext {
        diff: &empty_diff,
        existing_description: b"",
        target_branch: TargetBranchDisplay::Detached,
        parent: None,
        verbose_diff: Some("diff --git a/a.txt b/a.txt\n+hello\n"),
    });

    assert!(rendered.starts_with("\n# Please enter"), "{rendered}");
    assert!(
        rendered.contains("# Target branch: (detached)\n"),
        "{rendered}"
    );
    assert!(rendered.contains("# Parent: (root)\n"), "{rendered}");
    assert!(rendered.contains("#   (no file changes)\n"), "{rendered}");
    assert!(
        rendered.contains(pqvcs_cli_engine::commands::editor::SCISSOR_LINE),
        "{rendered}"
    );
    assert!(
        rendered.contains("diff --git a/a.txt b/a.txt\n+hello\n"),
        "{rendered}"
    );

    let no_branch = save_editor_template(&SaveTemplateContext {
        diff: &empty_diff,
        existing_description: b"",
        target_branch: TargetBranchDisplay::None,
        parent: Some(ParentDisplay {
            short_id: "12345678".to_owned(),
            summary: None,
        }),
        verbose_diff: None,
    });
    assert!(
        no_branch.contains("# Target branch: (none)\n"),
        "{no_branch}"
    );
    assert!(
        no_branch.contains("# Parent: 12345678 (no description)\n"),
        "{no_branch}"
    );
}

#[test]
fn build_verbose_diff_renders_text_patch_and_hides_binary_bytes() {
    use std::collections::BTreeMap;

    use pqvcs_kernel::history::EntryKind;

    use pqvcs_cli_engine::wc::state::Entry;
    use pqvcs_cli_engine::wc::tree::build_tree;

    let f = pqvcs_cli_core::ops::test_support::fixture();
    let store = f.repo.store();
    let blob = |data: &[u8]| {
        let mut enc = pqvcs_kernel::encoding::Encoder::new(pqvcs_kernel::encoding::DomainTag::BLOB);
        enc.bytes(data);
        store.put(&enc.finish().unwrap()).unwrap()
    };
    let empty_tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let file = |data: &[u8]| Entry {
        kind: EntryKind::File,
        target: blob(data),
    };

    let mut old_map = BTreeMap::new();
    old_map.insert(b"note.txt".to_vec(), file(b"line one\n"));
    let old_root = build_tree(store, &old_map).unwrap();

    let mut new_map = BTreeMap::new();
    new_map.insert(b"note.txt".to_vec(), file(b"line one\nline two\n"));
    new_map.insert(b"bin.dat".to_vec(), file(&[0x00, 0x01, 0x02, 0xff]));
    let new_root = build_tree(store, &new_map).unwrap();

    let patch = build_verbose_diff(store, Some(&old_root), &new_root, &empty_tree).unwrap();
    assert!(patch.contains("note.txt"), "{patch}");
    assert!(patch.contains("+line two"), "{patch}");
    assert!(patch.contains("bin.dat"), "{patch}");
    assert!(patch.contains("Binary"), "{patch}");
    assert!(
        !patch.contains('\0'),
        "binary NUL byte leaked into template"
    );
}

#[test]
fn draft_recovery_hint_mentions_last_editmsg_path() {
    let hint = draft_recovery_hint(Path::new("/tmp/repo/.ord/LAST_EDITMSG"));
    assert!(hint.contains("/tmp/repo/.ord/LAST_EDITMSG"), "{hint}");
    assert!(hint.contains("ord save -m"), "{hint}");
}

#[test]
fn format_save_confirmation_preserves_plain_and_emits_ansi_when_colored() {
    let proof_path = Path::new(".ord/proofs/abc123.ocp");
    let plain = format_save_confirmation(
        "kmnopqrs",
        1,
        2,
        3,
        b"fix\x1b[31mmsg",
        Some(proof_path),
        Style::plain(),
    );
    assert_eq!(
        plain,
        "saved kmnopqrs (1 added, 2 modified, 3 deleted): fix\\x1b[31mmsg\nproof .ord/proofs/abc123.ocp\n"
    );
    assert!(!plain.contains('\x1b'));

    let colored = format_save_confirmation(
        "kmnopqrs",
        1,
        2,
        3,
        b"fix\x1b[31mmsg",
        Some(proof_path),
        Style::colored(),
    );
    assert!(colored.contains("\x1b[1;32msaved\x1b[0m"));
    assert!(colored.contains("\x1b[1;35mkmnopqrs\x1b[0m"));
    assert!(colored.contains("\x1b[32m1 added\x1b[0m"));
    assert!(colored.contains("\x1b[33m2 modified\x1b[0m"));
    assert!(colored.contains("\x1b[31m3 deleted\x1b[0m"));
    assert!(colored.contains("fix\\x1b[31mmsg"));
    assert!(colored.contains("\x1b[1mproof\x1b[0m \x1b[35m.ord/proofs/abc123.ocp\x1b[0m"));
}
