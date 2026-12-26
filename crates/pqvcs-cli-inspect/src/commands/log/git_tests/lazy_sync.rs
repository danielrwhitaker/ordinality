use super::{
    base_query, fixture, init, op_type, record, revision_with_tree, store_commit, view, Canonical,
    CountingStore, Fixture, GitSyncRecord, HeadState, Listing, ObjectId, ObjectStore, Origin,
    RevisionQuery, FORMAT,
};

#[test]
fn log_n1_on_reopened_colocated_repo_reads_zero_git_sync_records_and_n2_hydrates_only_latest() {
    let mut f = fixture();
    let _wc = init(&mut f);
    let empty_tree = f
        .repo
        .store()
        .put(&pqvcs_kernel::history::Tree::empty().encode().unwrap())
        .unwrap();

    let num_syncs = 25usize;
    let (mut parent_rev, mut parent_git): (Option<ObjectId>, Option<pqvcs_kernel::git::GitId>) =
        (None, None);
    let mut import_sync_ids = Vec::with_capacity(num_syncs);
    let mut export_sync_ids = Vec::with_capacity(num_syncs);

    let record_op = |f: &mut Fixture, op: u64, head: &ObjectId, out: &ObjectId| {
        let v = view(head, Some(head));
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op,
            &v,
            std::slice::from_ref(out),
            None,
        )
        .unwrap();
    };

    for s in 0..num_syncs {
        let desc = format!("reopened imported commit {s:03}");
        let rev = revision_with_tree(
            &f.repo,
            parent_rev.clone().into_iter().collect(),
            empty_tree.clone(),
            desc.as_bytes(),
            1_000_000 + (s as u64) * 1_000,
        );
        let mut body = String::from("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n");
        if let Some(pg) = &parent_git {
            body.push_str(&format!("parent {}\n", hex::encode(pg.bytes())));
        }
        body.push_str(&format!(
            "author Author {s} <author{s}@example.invalid> {} +0000\n\
             committer Committer {s} <committer{s}@example.invalid> {} +0000\n\n\
             {desc}\n",
            2_000 + s,
            2_000 + s
        ));
        let (git, commit_id) = store_commit(&f, &rev, body.into_bytes(), Origin::Observed);
        parent_rev = Some(rev.clone());
        parent_git = Some(git.clone());

        let import_sync = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(b"refs/heads/main".to_vec()),
            vec![(b"refs/heads/main".to_vec(), git.clone())],
            vec![commit_id],
            vec![rev.clone()],
        )
        .unwrap();
        let import_sync_id = f.repo.store().put(&import_sync.encode().unwrap()).unwrap();
        record_op(&mut f, op_type::GIT_IMPORT, &rev, &import_sync_id);
        import_sync_ids.push(import_sync_id);

        let export_sync = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(b"refs/heads/main".to_vec()),
            vec![(b"refs/heads/main".to_vec(), git)],
            vec![],
            vec![],
        )
        .unwrap();
        let export_sync_id = f.repo.store().put(&export_sync.encode().unwrap()).unwrap();
        record_op(&mut f, op_type::GIT_EXPORT, &rev, &export_sync_id);
        export_sync_ids.push(export_sync_id);
    }

    let latest_imported_rev = parent_rev.clone().unwrap();
    let native_rev = revision_with_tree(
        &f.repo,
        vec![latest_imported_rev],
        empty_tree,
        b"native tip above 50 syncs",
        2_000_000,
    );
    record_op(&mut f, op_type::SNAPSHOT, &native_rev, &native_rev);

    // Warm `.ord/git/mapping-cache`.
    let _ = crate::git::mapping::load(&f.repo, &f.idx).unwrap();
    // Remove `.ord/opindex.cache` so cold oplog replay exercises deferred GIT_IMPORT hydration.
    let _ = std::fs::remove_file(f.repo.dir().join("opindex.cache"));

    // Reopen OpIndex read-only: must perform zero GitSyncRecord reads.
    let (replayed, _) = crate::ops::OpIndex::open_read_only(&f.repo).unwrap();
    assert_eq!(replayed.lazy_git_sync_reads(), 0);

    // `ord log -n 1` on native tip: zero GitSyncRecord reads in both OpIndex and Listing.
    let counted_n1 = CountingStore::new(f.repo.store());
    let mut listing_n1 =
        Listing::open_with_store(&f.repo, &counted_n1, &replayed, |_| None).unwrap();
    let out_n1 = listing_n1
        .revisions(&RevisionQuery {
            no_graph: true,
            ..base_query(1)
        })
        .unwrap();
    assert!(out_n1.contains("native tip above 50 syncs"), "{out_n1}");
    assert_eq!(replayed.lazy_git_sync_reads(), 0);
    for sync_id in import_sync_ids.iter().chain(&export_sync_ids) {
        assert_eq!(
            counted_n1.count(sync_id),
            0,
            "log -n 1 on native tip must not read any GitSyncRecord"
        );
    }

    // `ord log -n 2`: lazily loads only the latest GIT_IMPORT sync record.
    let counted_n2 = CountingStore::new(f.repo.store());
    let mut listing_n2 =
        Listing::open_with_store(&f.repo, &counted_n2, &replayed, |_| None).unwrap();
    let out_n2 = listing_n2
        .revisions(&RevisionQuery {
            no_graph: true,
            ..base_query(2)
        })
        .unwrap();
    let lines: Vec<&str> = out_n2.lines().collect();
    assert_eq!(lines.len(), 2, "{out_n2}");
    assert!(lines[0].contains("native tip above 50 syncs"), "{out_n2}");
    assert!(
        lines[1].contains("reopened imported commit 024")
            && lines[1].contains(
                "git author Author 24 <author24@example.invalid> 2024 +0000 (unverified)"
            ),
        "{out_n2}"
    );
    assert_eq!(replayed.lazy_git_sync_reads(), 1);
    for old_sync in &import_sync_ids[..import_sync_ids.len() - 1] {
        assert_eq!(counted_n2.count(old_sync), 0);
    }
    for export_sync in &export_sync_ids {
        assert_eq!(counted_n2.count(export_sync), 0);
    }
}
