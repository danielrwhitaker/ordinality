use super::*;

#[test]
fn resolve_mark_resolved_rejects_hfs_repository_aliases_in_conflict_dir() {
    let aliases: &[&str] = &[
        ".g\u{200c}it",
        ".o\u{feff}rd",
        ".g\u{200c}\u{0131}t",
        #[cfg(unix)]
        ".\x01git",
        #[cfg(unix)]
        ".\x08ord",
        #[cfg(unix)]
        ".\x7fgit",
        #[cfg(unix)]
        ".\x01g\u{0131}t",
    ];

    for (i, alias) in aliases.iter().copied().enumerate() {
        let (work, _keys, _env, ctx) = setup_repo_with_conflicts(&format!("hfs-alias-{i}"), vec![]);
        let repo = Repo::open(&work.path, LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = KeyStore::file(_keys.path.clone());
        let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();

        let id_a = store_bytes(&repo, b"side-a\n");
        let id_b = store_bytes(&repo, b"side-b\n");
        let mut cur_entries = BTreeMap::new();
        cur_entries.insert(
            b"ok.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: id_a,
            },
        );
        let cur_tree = build_tree(repo.store(), &cur_entries).unwrap();
        let mut oth_entries = BTreeMap::new();
        oth_entries.insert(
            b"ok.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: id_b,
            },
        );
        let oth_tree = build_tree(repo.store(), &oth_entries).unwrap();

        let conflict = Conflict {
            origin: ConflictOrigin::Merge,
            current: ConflictSide::entry(EntryKind::Directory, cur_tree),
            base: ConflictSide::absent(),
            other: ConflictSide::entry(EntryKind::Directory, oth_tree),
        };
        let cid = repo.store().put(&conflict.encode().unwrap()).unwrap();
        let mut flat = BTreeMap::new();
        flat.insert(
            b"dir".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: cid,
            },
        );
        let tree = build_tree(repo.store(), &flat).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![],
            predecessors: vec![],
            tree,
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
        drop(repo);

        // Place an HFS+ repository alias inside the conflicted directory on disk.
        let alias_dir = work.path.join("dir").join("sub").join(alias);
        fs::create_dir_all(&alias_dir).unwrap();
        fs::write(alias_dir.join("payload"), b"malicious").unwrap();
        fs::write(work.path.join("dir/ok.txt"), b"resolved\n").unwrap();

        let args = ResolveArgs {
            revision: None,
            list: false,
            show: false,
            extract: None,
            side: None,
            take: None,
            mark_resolved: true,
            allow_markers: false,
            tool: None,
            all: false,
            force: false,
            paths: vec![PathBuf::from("dir")],
        };
        let err = resolve(&args, &ctx).expect_err(&format!(
            "expected ord resolve --mark-resolved to reject alias {alias:?}"
        ));
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::InvalidParams(msg))
                    if msg.contains("repository directory alias")
            ),
            "unexpected error for {alias:?}: {err:?}"
        );

        // Verify the conflict was not resolved or committed with the alias entry.
        let repo = Repo::open(&work.path, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let wc = load_working_copy(&repo, &idx).unwrap();
        assert_eq!(
            wc.flat.get(b"dir".as_slice()).map(|e| e.kind),
            Some(EntryKind::Conflict),
            "conflict should remain unresolved after rejecting {alias:?}"
        );
        assert!(
            !wc.flat.keys().any(|k| k.starts_with(b"dir/")),
            "no child entries under dir/ should have been committed for {alias:?}"
        );
    }
}
