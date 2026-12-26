use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::Entry as WcEntry;
use pqvcs_cli_core::wc::tree::TreeCache;
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::config::{Eol, GitConfig};
use pqvcs_cli_git::git::MAX_ATTRIBUTES_FILE_BYTES;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use std::collections::BTreeMap;
use std::fs;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::TreeEntry;

use pqvcs_cli_core::ops::test_support::TestDir;
use pqvcs_cli_git::git::attributes::{
    read_optional, take_disk_attribute_reads, take_ord_attr_tree_decodes, Attributes,
    AttributesLoader, CrlfAttr, Text,
};
use pqvcs_cli_git::git::config::{AutoCrlf, RefStorage};

pub(crate) fn config(autocrlf: AutoCrlf, eol: Eol) -> GitConfig {
    GitConfig {
        autocrlf,
        eol,
        symlinks: true,
        ignorecase: false,
        name: None,
        email: None,
        editor: None,
        excludes_file: None,
        attributes_file: None,
        object_format: ObjectFormat::Sha1,
        ref_storage: RefStorage::Files,
        sparse_checkout: false,
        worktree: None,
        bare: false,
        filters: std::collections::BTreeMap::new(),
        filter_required: std::collections::BTreeSet::new(),
        non_deterministic_filters: std::collections::BTreeSet::new(),
        lfs_storage: None,
        hooks_path: None,
        has_branch_upstream: false,
    }
}

fn attr_entry(repo: &Repo, kind: EntryKind, bytes: &[u8]) -> TreeEntry {
    TreeEntry {
        name: b".gitattributes".to_vec(),
        kind,
        target: store_file(
            repo.store(),
            repo.config().hash,
            bytes,
            &ChunkerParams::default(),
        )
        .unwrap(),
    }
}

fn tree(repo: &Repo, entries: Vec<TreeEntry>) -> ObjectId {
    let tree = Tree::new(entries).unwrap();
    repo.store().put(&tree.encode().unwrap()).unwrap()
}

#[test]
fn loads_tree_not_worktree_and_overrides_per_attribute() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let nested = tree(
        &repo,
        vec![attr_entry(
            &repo,
            EntryKind::Executable,
            b"* binary !filter",
        )],
    );
    let root = tree(
        &repo,
        vec![
            attr_entry(&repo, EntryKind::File, b"* text=auto filter=lfs"),
            TreeEntry {
                name: b"sub".to_vec(),
                kind: EntryKind::Directory,
                target: nested,
            },
        ],
    );
    fs::write(dir.0.join(".gitattributes"), b"* -text").unwrap();
    fs::write(dir.0.join("global"), b"* -text crlf=input eol=lf").unwrap();
    fs::create_dir_all(dir.0.join(".git/info")).unwrap();
    fs::write(
        dir.0.join(".git/info/attributes"),
        b"sub/keep !text eol=crlf",
    )
    .unwrap();
    let mut cfg = config(AutoCrlf::False, Eol::Native);
    cfg.attributes_file = Some("global".into());
    let attrs = Attributes::from_tree(&repo, &root, &cfg).unwrap();
    let other = attrs.for_path(b"other/sub/file").unwrap();
    assert!(matches!(other.text, Text::Auto) && other.filter.as_deref() == Some(b"lfs"));
    assert!(matches!(other.crlf, Some(CrlfAttr::Input)));
    let child = attrs.for_path(b"sub/file").unwrap();
    assert!(matches!(child.text, Text::Unset) && child.filter.is_none());
    assert!(matches!(child.eol, Some(Eol::Lf)));
    let keep = attrs.for_path(b"sub/keep").unwrap();
    assert!(matches!(keep.text, Text::Unspecified) && keep.filter.is_none());
    assert!(matches!(keep.eol, Some(Eol::Crlf)));
}

#[test]
fn patterns_match_entries_not_ancestors() {
    let mut attrs = Attributes::new(true);
    attrs.add_file(
        b"",
        b"\xef\xbb\xbf*.TXT text\r\ndir/ filter=lfs\n/dir ident\n!other text",
    );
    attrs.add_file(
        b"dir",
        b"/a?/[ab] working-tree-encoding=UTF-16\n**/q crlf=input",
    );
    assert!(attrs.for_path(b"DIR").unwrap().ident);
    let child = attrs.for_path(b"dir/sub/file.txt").unwrap();
    assert!(matches!(child.text, Text::Set) && !child.ident && child.filter.is_none());
    assert_eq!(
        attrs.for_path(b"dir/a1/b").unwrap().encoding.as_deref(),
        Some(b"UTF-16".as_slice())
    );
    assert!(attrs.for_path(b"dir/x/a1/b").unwrap().encoding.is_none());
    assert!(matches!(
        attrs.for_path(b"dir/x/q").unwrap().crlf,
        Some(CrlfAttr::Input)
    ));
    assert!(matches!(
        attrs.for_path(b"other").unwrap().text,
        Text::Unspecified
    ));
}

#[test]
fn quoted_byte_patterns_and_invalid_attribute_names() {
    let mut attrs = Attributes::new(false);
    attrs.add_file(
        b"",
        br##"
            # comment
            "#space \377\n " text
            \!literal ident
            bad text invalid/name
        "##,
    );
    assert!(matches!(
        attrs.for_path(b"#space \xff\n ").unwrap().text,
        Text::Set
    ));
    assert!(attrs.for_path(b"!literal").unwrap().ident);
    assert!(matches!(
        attrs.for_path(b"bad").unwrap().text,
        Text::Unspecified
    ));
}

#[test]
fn macros_expand_only_winning_sets_in_attribute_order() {
    let mut attrs = Attributes::new(false);
    attrs.add_file(
        b"",
        b"* pack\n[attr]pack nested text\n[attr]nested pack ident\n\
            override pack -text\ndisabled -pack\nreset !pack\nvalued pack=1",
    );
    attrs.add_file(b"dir", b"[attr]pack -text\nfile pack");
    for path in [b"dir/file".as_slice(), b"file"] {
        let result = attrs.for_path(path).unwrap();
        assert!(matches!(result.text, Text::Set) && result.ident);
    }
    assert!(matches!(
        attrs.for_path(b"override").unwrap().text,
        Text::Unset
    ));
    for path in [b"disabled".as_slice(), b"reset", b"valued"] {
        let result = attrs.for_path(path).unwrap();
        assert!(matches!(result.text, Text::Unspecified) && !result.ident);
    }
}

#[test]
fn read_optional_rejects_oversized_and_non_regular_files() {
    let dir = TestDir::new();
    let path = dir.0.join("attributes");

    // Missing file returns empty.
    assert!(read_optional(&path, false).unwrap().is_empty());
    assert!(read_optional(&path, true).unwrap().is_empty());

    // Oversized file returns CliError::Io.
    fs::File::create(&path)
        .unwrap()
        .set_len(MAX_ATTRIBUTES_FILE_BYTES + 1)
        .unwrap();
    assert!(matches!(
        read_optional(&path, false),
        Err(CliError::Io { .. })
    ));
    assert!(matches!(
        read_optional(&path, true),
        Err(CliError::Io { .. })
    ));
    fs::remove_file(&path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // FIFO returns CliError::Io without blocking.
        pqvcs_cli_git::mkfifo_for_test(&path, "0600");
        assert!(matches!(
            read_optional(&path, false),
            Err(CliError::Io { .. })
        ));
        assert!(matches!(
            read_optional(&path, true),
            Err(CliError::Io { .. })
        ));
        fs::remove_file(&path).unwrap();

        // Symlink to /dev/null returns CliError::Io without blocking.
        symlink("/dev/null", &path).unwrap();
        assert!(matches!(
            read_optional(&path, false),
            Err(CliError::Io { .. })
        ));
        assert!(matches!(
            read_optional(&path, true),
            Err(CliError::Io { .. })
        ));
        fs::remove_file(&path).unwrap();

        // Symlink to regular file: refused when follow_symlinks=false, allowed when true.
        let target = dir.0.join("target-attrs");
        fs::write(&target, b"*.txt text\n").unwrap();
        symlink(&target, &path).unwrap();
        assert!(matches!(
            read_optional(&path, false),
            Err(CliError::Io { .. })
        ));
        assert_eq!(read_optional(&path, true).unwrap(), b"*.txt text\n");
    }
}

#[test]
fn session_loader_reads_disk_attributes_once_and_caches_subtrees() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    fs::write(dir.0.join("global-attrs"), b"*.glob text\n").unwrap();
    fs::create_dir_all(dir.0.join(".git/info")).unwrap();
    fs::write(dir.0.join(".git/info/attributes"), b"*.info eol=crlf\n").unwrap();

    let mut cfg = config(AutoCrlf::False, Eol::Native);
    cfg.attributes_file = Some("global-attrs".into());

    let dir_count = 32_usize;
    let mut subdirs: Vec<TreeEntry> = (0..dir_count)
        .map(|i| {
            let file_blob = store_file(
                repo.store(),
                repo.config().hash,
                format!("hello {i}\n").as_bytes(),
                &ChunkerParams::default(),
            )
            .unwrap();
            let mut entries = vec![TreeEntry {
                name: b"file.txt".to_vec(),
                kind: EntryKind::File,
                target: file_blob,
            }];
            if i == 0 {
                entries.push(attr_entry(&repo, EntryKind::File, b"*.txt text\n"));
            }
            TreeEntry {
                name: format!("d{i:02}").into_bytes(),
                kind: EntryKind::Directory,
                target: tree(&repo, entries),
            }
        })
        .collect();

    let mut roots = vec![tree(&repo, subdirs.clone())];
    for step in 1..5_usize {
        let updated_blob = store_file(
            repo.store(),
            repo.config().hash,
            format!("updated {step}\n").as_bytes(),
            &ChunkerParams::default(),
        )
        .unwrap();
        let mut entries = vec![TreeEntry {
            name: b"file.txt".to_vec(),
            kind: EntryKind::File,
            target: updated_blob,
        }];
        if step == 2 {
            entries.push(attr_entry(&repo, EntryKind::File, b"*.txt -text\n"));
        }
        subdirs[step].target = tree(&repo, entries);
        roots.push(tree(&repo, subdirs.clone()));
    }

    let mut loader = AttributesLoader::new(&repo, &cfg);
    let _ = take_disk_attribute_reads();
    let _ = take_ord_attr_tree_decodes();

    for root in &roots {
        let attrs = loader.load(&repo, root).unwrap();
        assert!(matches!(attrs.for_path(b"x.glob").unwrap().text, Text::Set));
        assert!(matches!(
            attrs.for_path(b"x.info").unwrap().eol,
            Some(Eol::Crlf)
        ));
        assert!(matches!(
            attrs.for_path(b"d00/file.txt").unwrap().text,
            Text::Set
        ));
    }
    // Re-loading an already resolved root hits the resolved cache with 0 work.
    let cached = loader.load(&repo, &roots[2]).unwrap();
    assert!(matches!(
        cached.for_path(b"d02/file.txt").unwrap().text,
        Text::Unset
    ));

    // Disk attributes (global + .git/info/attributes) were read exactly once.
    assert_eq!(take_disk_attribute_reads(), 2);
    // First root decodes 1 + 32 = 33 trees; each of the 4 subsequent roots
    // decodes only the new root + 1 changed directory (2 trees each) = 41 total.
    assert_eq!(take_ord_attr_tree_decodes(), (1 + dir_count) + 4 * 2);

    // Cached validate_tree_budget still enforces MAX_DEPTH on a deep prefix with 0 decodes.
    let mut deep = tree(&repo, vec![]);
    for _ in 0..200 {
        deep = tree(
            &repo,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: deep,
            }],
        );
    }
    loader
        .validate_tree_budget(repo.store(), &deep, b"")
        .unwrap();
    let _ = take_ord_attr_tree_decodes();
    let deep_prefix = vec!["p"; 60].join("/");
    assert!(matches!(
        loader.validate_tree_budget(repo.store(), &deep, deep_prefix.as_bytes()),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
    assert_eq!(take_ord_attr_tree_decodes(), 0);
}

#[test]
fn has_delegated_rules_detects_direct_macro_and_info_rules() {
    let mut plain = Attributes::new(false);
    plain.add_file(b"", b"*.txt text eol=crlf\n*.bin binary\n");
    assert!(!plain.has_delegated_rules());

    let mut unset_only = Attributes::new(false);
    unset_only.add_file(
        b"",
        b"*.a -filter !ident -working-tree-encoding\n*.b !filter -ident !working-tree-encoding\n",
    );
    assert!(!unset_only.has_delegated_rules());

    for rule in [
        b"*.f filter=custom\n".as_slice(),
        b"*.f filter\n".as_slice(),
        b"*.i ident\n".as_slice(),
        b"*.e working-tree-encoding=UTF-16LE\n".as_slice(),
        b"[attr]custom filter=demo\n".as_slice(),
        b"[attr]with_ident ident\n".as_slice(),
        b"[attr]with_enc working-tree-encoding=UTF-16LE\n".as_slice(),
    ] {
        let mut attrs = Attributes::new(false);
        attrs.add_file(b"", rule);
        assert!(
            attrs.has_delegated_rules(),
            "expected delegated rules for {:?}",
            String::from_utf8_lossy(rule)
        );
    }

    let mut info_only = Attributes::new(false);
    info_only.info = info_only.parse(b"*.i ident\n", true);
    assert!(info_only.has_delegated_rules());
}

#[test]
fn has_lfs_filter_detects_direct_macro_and_info_rules() {
    let mut plain = Attributes::new(false);
    plain.add_file(b"", b"*.txt text eol=crlf\n*.bin binary\n");
    assert!(!plain.has_lfs_filter());

    for non_lfs in [
        b"*.f filter=custom\n".as_slice(),
        b"*.f filter\n".as_slice(),
        b"*.f -filter\n".as_slice(),
        b"*.f !filter\n".as_slice(),
        b"*.i ident\n".as_slice(),
        b"[attr]custom filter=demo\n".as_slice(),
    ] {
        let mut attrs = Attributes::new(false);
        attrs.add_file(b"", non_lfs);
        assert!(
            !attrs.has_lfs_filter(),
            "unexpected has_lfs_filter for {:?}",
            String::from_utf8_lossy(non_lfs)
        );
    }

    for lfs_rule in [
        b"*.bin filter=lfs\n".as_slice(),
        b"*.bin filter=lfs diff=lfs merge=lfs -text\n".as_slice(),
        b"[attr]lfs_asset filter=lfs -text\n".as_slice(),
    ] {
        let mut attrs = Attributes::new(false);
        attrs.add_file(b"", lfs_rule);
        assert!(
            attrs.has_lfs_filter(),
            "expected has_lfs_filter for {:?}",
            String::from_utf8_lossy(lfs_rule)
        );
    }

    let mut subdir = Attributes::new(false);
    subdir.add_file(b"assets", b"*.bin filter=lfs\n");
    assert!(subdir.has_lfs_filter());

    let mut info_only = Attributes::new(false);
    info_only.info = info_only.parse(b"*.bin filter=lfs\n", true);
    assert!(info_only.has_lfs_filter());
}

#[test]
fn from_tree_cached_reads_each_unique_tree_once() {
    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: std::cell::RefCell<Vec<ObjectId>>,
    }
    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, pqvcs_kernel::KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, pqvcs_kernel::KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, pqvcs_kernel::KernelError> {
            self.inner.contains(id)
        }
    }

    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let shared_sub = tree(
        &repo,
        vec![attr_entry(&repo, EntryKind::File, b"*.txt text\n")],
    );
    let root = tree(
        &repo,
        vec![
            TreeEntry {
                name: b"a".to_vec(),
                kind: EntryKind::Directory,
                target: shared_sub.clone(),
            },
            TreeEntry {
                name: b"b".to_vec(),
                kind: EntryKind::Directory,
                target: shared_sub.clone(),
            },
        ],
    );

    let counting = CountingStore {
        inner: repo.store(),
        gets: std::cell::RefCell::new(Vec::new()),
    };
    let mut cache = TreeCache::new(&counting);
    let cfg = config(AutoCrlf::False, Eol::Lf);
    let attrs = Attributes::from_tree_cached(&repo, &mut cache, &root, &cfg).unwrap();
    assert_eq!(attrs.for_path(b"a/note.txt").unwrap().text, Text::Set);
    assert_eq!(attrs.for_path(b"b/note.txt").unwrap().text, Text::Set);
    assert_eq!(
        counting.gets.borrow().as_slice(),
        &[root, shared_sub],
        "each unique Tree must be read from the object store at most once"
    );
}

#[test]
fn from_tree_in_reads_staged_uncommitted_batch_objects() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let cfg = config(AutoCrlf::False, Eol::Native);
    let batch = repo.store().batch();

    let nested_attr = store_file(
        &batch,
        repo.config().hash,
        b"*.txt text eol=crlf\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let nested_tree = Tree::new(vec![TreeEntry {
        name: b".gitattributes".to_vec(),
        kind: EntryKind::File,
        target: nested_attr,
    }])
    .unwrap();
    let nested_id = batch.put(&nested_tree.encode().unwrap()).unwrap();
    let root_tree = Tree::new(vec![TreeEntry {
        name: b"sub".to_vec(),
        kind: EntryKind::Directory,
        target: nested_id,
    }])
    .unwrap();
    let root_id = batch.put(&root_tree.encode().unwrap()).unwrap();

    // Uncommitted batch objects are invisible to the committed store.
    assert!(matches!(
        Attributes::from_tree(&repo, &root_id, &cfg),
        Err(CliError::Kernel(KernelError::NotFound(_)))
    ));

    // Reading through the batch sees the staged tree and .gitattributes blob.
    let staged = Attributes::from_tree_in(&repo, &batch, &root_id, &cfg).unwrap();
    let attrs = staged.for_path(b"sub/note.txt").unwrap();
    assert_eq!(attrs.text, Text::Set);
    assert_eq!(attrs.eol, Some(Eol::Crlf));

    // Session-scoped AttributesLoader::load_in also reads from the uncommitted batch.
    let mut loader = AttributesLoader::new(&repo, &cfg);
    let loaded = loader.load_in(&batch, &root_id).unwrap();
    assert_eq!(loaded.for_path(b"sub/note.txt").unwrap(), attrs);

    // After finish, the committed store produces the same result.
    batch.finish().unwrap();
    let committed = Attributes::from_tree(&repo, &root_id, &cfg).unwrap();
    assert_eq!(committed.for_path(b"sub/note.txt").unwrap(), attrs);
}

#[test]
fn delegated_rule_scopes_isolate_sibling_directories_and_prefix_boundaries() {
    let mut attrs = Attributes::new(false);
    attrs.add_file(b"sub", b"*.txt ident\n");
    attrs.add_file(b"assets", b"*.bin filter=lfs -text\n");

    // Repo-wide check still sees delegated rules.
    assert!(attrs.has_delegated_rules());

    // Subtree checks affect root, the directory itself, and descendants,
    // but never sibling directories or prefix-colliding names like `sub2`.
    assert!(attrs.has_delegated_rules_in_subtree(b""));
    assert!(attrs.has_delegated_rules_in_subtree(b"sub"));
    assert!(attrs.has_delegated_rules_in_subtree(b"sub/nested"));
    assert!(attrs.has_delegated_rules_in_subtree(b"assets"));
    assert!(attrs.has_delegated_rules_in_subtree(b"assets/deep"));
    assert!(!attrs.has_delegated_rules_in_subtree(b"other"));
    assert!(!attrs.has_delegated_rules_in_subtree(b"sub2"));
    assert!(!attrs.has_delegated_rules_in_subtree(b"assets_extra"));

    // Per-directory checks only match rules at that directory or an ancestor.
    assert!(!attrs.has_delegated_rules_for_dir(b""));
    assert!(attrs.has_delegated_rules_for_dir(b"sub"));
    assert!(attrs.has_delegated_rules_for_dir(b"sub/nested"));
    assert!(!attrs.has_delegated_rules_for_dir(b"other"));
    assert!(!attrs.has_delegated_rules_for_dir(b"sub2"));

    // For export, `ident` is non-opaque, and `filter=lfs` is non-opaque only
    // when GitConfig configures standard Git LFS commands.
    let mut lfs_cfg = config(AutoCrlf::False, Eol::Native);
    lfs_cfg.filters.insert(
        b"filter.lfs.clean".to_vec(),
        b"git-lfs clean -- %f".to_vec(),
    );
    lfs_cfg.filters.insert(
        b"filter.lfs.process".to_vec(),
        b"git-lfs filter-process".to_vec(),
    );
    assert!(!attrs.has_opaque_delegated_rules_in_subtree(b"", &lfs_cfg));
    assert!(!attrs.has_opaque_delegated_rules_in_subtree(b"sub", &lfs_cfg));
    assert!(!attrs.has_opaque_delegated_rules_in_subtree(b"assets", &lfs_cfg));
    assert!(!attrs.has_opaque_delegated_rules_in_subtree(b"other", &lfs_cfg));

    // If `filter.lfs.clean` is changed to a custom command (or unset), `assets`
    // becomes opaque while `other` and `sub` remain reusable.
    let mut custom_cfg = config(AutoCrlf::False, Eol::Native);
    custom_cfg
        .filters
        .insert(b"filter.lfs.clean".to_vec(), b"sh tools/custom.sh".to_vec());
    assert!(attrs.has_opaque_delegated_rules_in_subtree(b"", &custom_cfg));
    assert!(attrs.has_opaque_delegated_rules_in_subtree(b"assets", &custom_cfg));
    assert!(attrs.has_opaque_delegated_rules_in_subtree(b"assets/deep", &custom_cfg));
    assert!(!attrs.has_opaque_delegated_rules_in_subtree(b"sub", &custom_cfg));
    assert!(!attrs.has_opaque_delegated_rules_in_subtree(b"other", &custom_cfg));
    assert!(!attrs.has_opaque_delegated_rules_in_subtree(b"assets2", &custom_cfg));

    // Root macros and `.git/info/attributes` with opaque filters apply repo-wide.
    let mut macro_attrs = Attributes::new(false);
    macro_attrs.add_file(b"", b"[attr]custom filter=demo\n");
    assert!(macro_attrs.has_opaque_delegated_rules_in_subtree(b"other", &lfs_cfg));

    let mut info_attrs = Attributes::new(false);
    info_attrs.info = info_attrs.parse(b"*.x filter=demo\n", true);
    assert!(info_attrs.has_opaque_delegated_rules_in_subtree(b"other", &lfs_cfg));
}

#[test]
fn from_entries_in_matches_from_tree_with_zero_tree_decodes() {
    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: std::cell::RefCell<Vec<ObjectId>>,
    }
    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, pqvcs_kernel::KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, pqvcs_kernel::KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, pqvcs_kernel::KernelError> {
            self.inner.contains(id)
        }
    }

    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let root_attr = attr_entry(&repo, EntryKind::File, b"*.txt text\n*.bin filter=lfs\n");
    let nested_attr = attr_entry(
        &repo,
        EntryKind::Executable,
        b"*.txt -text\n*.dat filter=lfs\n",
    );
    let symlink_attr = attr_entry(&repo, EntryKind::Symlink, b"*.sym filter=lfs\n");
    let sub_tree = tree(&repo, vec![nested_attr.clone()]);
    let sym_tree = tree(&repo, vec![symlink_attr.clone()]);
    let root_id = tree(
        &repo,
        vec![
            root_attr.clone(),
            TreeEntry {
                name: b"nested".to_vec(),
                kind: EntryKind::Directory,
                target: sub_tree.clone(),
            },
            TreeEntry {
                name: b"symdir".to_vec(),
                kind: EntryKind::Directory,
                target: sym_tree.clone(),
            },
        ],
    );

    let ext_path = repo.root().join("ext.gitattributes");
    std::fs::write(&ext_path, b"*.ext filter=lfs\n").unwrap();
    let info_path = repo.root().join(".git/info/attributes");
    std::fs::create_dir_all(info_path.parent().unwrap()).unwrap();
    std::fs::write(&info_path, b"*.info filter=lfs\n").unwrap();

    let mut cfg = config(AutoCrlf::False, Eol::Lf);
    cfg.attributes_file = Some(ext_path);

    let mut entries = BTreeMap::new();
    entries.insert(
        b".gitattributes".to_vec(),
        WcEntry {
            kind: EntryKind::File,
            target: root_attr.target.clone(),
        },
    );
    entries.insert(
        b"nested/.gitattributes".to_vec(),
        WcEntry {
            kind: EntryKind::Executable,
            target: nested_attr.target.clone(),
        },
    );
    entries.insert(
        b"symdir/.gitattributes".to_vec(),
        WcEntry {
            kind: EntryKind::Symlink,
            target: symlink_attr.target.clone(),
        },
    );

    let counting = CountingStore {
        inner: repo.store(),
        gets: std::cell::RefCell::new(Vec::new()),
    };
    let from_entries = Attributes::from_entries_in(&repo, &counting, &entries, &cfg).unwrap();
    let from_tree = Attributes::from_tree(&repo, &root_id, &cfg).unwrap();

    for path in [
        &b"a.txt"[..],
        b"nested/a.txt",
        b"asset.bin",
        b"nested/asset.dat",
        b"symdir/a.sym",
        b"a.ext",
        b"a.info",
    ] {
        assert_eq!(
            from_entries.for_path(path).unwrap(),
            from_tree.for_path(path).unwrap(),
            "attributes mismatch for {}",
            String::from_utf8_lossy(path)
        );
    }
    let gets = counting.gets.borrow();
    assert!(!gets.contains(&root_id));
    assert!(!gets.contains(&sub_tree));
    assert!(!gets.contains(&sym_tree));
    assert_eq!(gets.len(), 2, "must read only the two .gitattributes blobs");
}
