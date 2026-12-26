use super::*;
use crate::ops::record;
use crate::ops::test_support::{fixture, init, revision, snapshot, view};
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
#[test]
fn ambiguous_revision_prefix_lists_at_most_five_candidates() {
    let mut f = fixture();
    init(&mut f);
    for i in 0..6u8 {
        snapshot(&mut f, ChangeId::random().unwrap(), &[i]);
    }
    assert_eq!(f.idx.revisions().len(), 7);
    // The empty prefix (below the minimum, so asked of the matcher
    // directly) matches all seven Revisions.
    match by_revision_prefix(&f.idx, None, "x", "x", "").unwrap_err() {
        CliError::AmbiguousRevision { prefix, candidates } => {
            assert_eq!(prefix, "x");
            let first: Vec<String> = f.idx.revisions()[..5].iter().map(|r| r.render()).collect();
            assert_eq!(candidates, first);
        }
        other => panic!("expected ambiguity, got {other}"),
    }
}
struct FullTestContext {
    authors: HashMap<ObjectId, Vec<String>>,
    mine: HashSet<ObjectId>,
    agents: HashMap<ObjectId, Vec<String>>,
}

impl RevsetContext for FullTestContext {
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError> {
        Ok(self.authors.get(id).cloned().unwrap_or_default())
    }

    fn is_mine(&mut self, id: &ObjectId) -> Result<bool, CliError> {
        Ok(self.mine.contains(id))
    }

    fn agent_fields(&mut self, id: &ObjectId) -> Result<Option<Vec<String>>, CliError> {
        Ok(self.agents.get(id).cloned())
    }
}

fn tree_with_entries(
    repo: &Repo,
    entries: &[(&[u8], pqvcs_kernel::history::EntryKind, &[u8])],
) -> ObjectId {
    let mut flat = std::collections::BTreeMap::new();
    for &(path, kind, content) in entries {
        let target = if kind == pqvcs_kernel::history::EntryKind::Conflict {
            let conflict = pqvcs_kernel::history::Conflict {
                origin: pqvcs_kernel::history::ConflictOrigin::Merge,
                base: pqvcs_kernel::history::ConflictSide::absent(),
                current: pqvcs_kernel::history::ConflictSide::absent(),
                other: pqvcs_kernel::history::ConflictSide::absent(),
            };
            repo.store().put(&conflict.encode().unwrap()).unwrap()
        } else {
            pqvcs_kernel::chunk::store_file(
                repo.store(),
                repo.config().hash,
                content,
                &pqvcs_kernel::chunk::ChunkerParams::default(),
            )
            .unwrap()
        };
        flat.insert(path.to_vec(), crate::wc::state::Entry { kind, target });
    }
    crate::wc::build_tree(repo.store(), &flat).unwrap()
}

fn rev_with_tree(
    repo: &Repo,
    parents: Vec<ObjectId>,
    tree: ObjectId,
    description: &[u8],
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: vec![],
        tree,
        description: description.to_vec(),
        time,
    };
    repo.store().put(&change.encode().unwrap()).unwrap()
}

#[test]
fn evaluates_new_revset_predicates_and_rejects_bad_args() {
    use pqvcs_kernel::history::EntryKind;

    let mut f = fixture();
    init(&mut f);

    // Timestamps:
    // 2026-11-01T00:00:00Z = 1_793_491_200_000
    // 2026-12-01T00:00:00Z = 1_796_083_200_000
    // 2026-12-10T12:00:00Z = 1_796_904_000_000
    // 2026-12-15T00:00:00Z = 1_797_292_800_000
    let t_nov = parse_date_spec("2026-11-01T00:00:00Z")
        .unwrap()
        .to_millis(0, DateBound::Start);
    let t_dec1 = parse_date_spec("2026-12-01T00:00:00Z")
        .unwrap()
        .to_millis(0, DateBound::Start);
    let t_dec10 = parse_date_spec("2026-12-10T12:00:00Z")
        .unwrap()
        .to_millis(0, DateBound::Start);
    let t_dec15 = parse_date_spec("2026-12-15T00:00:00Z")
        .unwrap()
        .to_millis(0, DateBound::Start);

    let empty_t = tree_with_entries(&f.repo, &[]);
    let t_a = tree_with_entries(&f.repo, &[(b"src/a.txt", EntryKind::File, b"a1\n")]);
    let t_b = tree_with_entries(
        &f.repo,
        &[
            (b"src/a.txt", EntryKind::File, b"a1\n"),
            (b"docs/b.txt", EntryKind::File, b"b1\n"),
        ],
    );
    let t_conflict = tree_with_entries(
        &f.repo,
        &[
            (b"src/a.txt", EntryKind::Conflict, b""),
            (b"docs/b.txt", EntryKind::File, b"b1\n"),
        ],
    );

    let r0 = rev_with_tree(&f.repo, vec![], empty_t.clone(), b"empty root", t_nov);
    let a1 = rev_with_tree(&f.repo, vec![r0.clone()], t_a.clone(), b"add a", t_dec1);
    let a2 = rev_with_tree(
        &f.repo,
        vec![a1.clone()],
        t_a.clone(),
        b"empty child",
        t_dec10,
    );
    let b1 = rev_with_tree(&f.repo, vec![a1.clone()], t_b.clone(), b"add b", t_dec10);
    let m = rev_with_tree(
        &f.repo,
        vec![a2.clone(), b1.clone()],
        t_conflict,
        b"merge conflict",
        t_dec15,
    );

    for rev in [&r0, &a1, &a2, &b1] {
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(rev, None),
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new(m.clone(), vec![(b"main".to_vec(), a1.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&m),
        None,
    )
    .unwrap();

    let mut ctx = FullTestContext {
        authors: HashMap::from([
            (r0.clone(), vec!["you 111111111111".to_owned()]),
            (a1.clone(), vec!["you 111111111111".to_owned()]),
            (a2.clone(), vec!["agent a1a1a1a1 run1".to_owned()]),
            (
                b1.clone(),
                vec![
                    "other device 222222222222".to_owned(),
                    "agent spoof <agent@example.com>".to_owned(),
                ],
            ),
            (m.clone(), vec!["you 111111111111".to_owned()]),
        ]),
        mine: [r0.clone(), a1.clone(), m.clone()].into_iter().collect(),
        agents: HashMap::from([(
            a2.clone(),
            vec![
                "a1a1a1a1".to_owned(),
                "run1".to_owned(),
                "agent a1a1a1a1 run1".to_owned(),
            ],
        )]),
    };

    let set =
        |revs: &[&ObjectId]| -> HashSet<ObjectId> { revs.iter().map(|r| (*r).clone()).collect() };

    // descendants, children, parents
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "descendants(main)", &mut ctx).unwrap(),
        set(&[&a1, &a2, &b1, &m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "children(main)", &mut ctx).unwrap(),
        set(&[&a2, &b1])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "parents(@)", &mut ctx).unwrap(),
        set(&[&a2, &b1])
    );

    // conflicts, empty, merges
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "conflicts()", &mut ctx).unwrap(),
        set(&[&m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "empty()", &mut ctx).unwrap(),
        set(&[&r0, &a2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "merges()", &mut ctx).unwrap(),
        set(&[&m])
    );

    // files(path) matches both file and directory paths, including Windows backslash separators.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "files(\"src/a.txt\")", &mut ctx).unwrap(),
        set(&[&a1, &m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, r#"files("src\\a.txt")"#, &mut ctx).unwrap(),
        set(&[&a1, &m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, r"files(src\a.txt)", &mut ctx).unwrap(),
        set(&[&a1, &m])
    );
    assert_eq!(
        resolve_set(
            &f.repo,
            &f.idx,
            r#"diff_contains("a1", "src\\a.txt")"#,
            &mut ctx
        )
        .unwrap(),
        resolve_set(
            &f.repo,
            &f.idx,
            r#"diff_contains("a1", "src/a.txt")"#,
            &mut ctx
        )
        .unwrap()
    );
    assert_eq!(
        resolve_set(
            &f.repo,
            &f.idx,
            r#"diff_contains("a1", "src\\a.txt")"#,
            &mut ctx
        )
        .unwrap(),
        set(&[&a1])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "files(docs)", &mut ctx).unwrap(),
        set(&[&b1])
    );

    // mine() and agent([query]) strictly respect verified signer metadata (never spoofed Git author).
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "mine()", &mut ctx).unwrap(),
        set(&[&r0, &a1, &m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "agent()", &mut ctx).unwrap(),
        set(&[&a2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "agent(run1)", &mut ctx).unwrap(),
        set(&[&a2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "agent(spoof)", &mut ctx).unwrap(),
        set(&[])
    );

    // after(date) and before(date)
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "after(2026-12-01)", &mut ctx).unwrap(),
        set(&[&a1, &a2, &b1, &m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "before(2026-12-01)", &mut ctx).unwrap(),
        set(&[&r0])
    );
    assert_eq!(
        resolve_set(
            &f.repo,
            &f.idx,
            "after(2026-12-02) & before(2026-12-15)",
            &mut ctx
        )
        .unwrap(),
        set(&[&a2, &b1])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "after(2026-12-10T12:00:00Z)", &mut ctx).unwrap(),
        set(&[&a2, &b1, &m])
    );

    // Relative durations parse and resolve cleanly.
    assert!(parse_date_spec("7d").is_ok());
    assert!(parse_date_spec("24h ago").is_ok());
    assert!(parse_date_spec("30m").is_ok());
    assert!(parse_date_spec("2w").is_ok());
    assert!(parse_date_spec("now").is_ok());
    assert!(parse_date_spec("today").is_ok());
    assert!(parse_date_spec("yesterday").is_ok());
    assert_eq!(
        parse_date_spec("2026-12-01")
            .unwrap()
            .to_millis(0, DateBound::End)
            - parse_date_spec("2026-12-01")
                .unwrap()
                .to_millis(0, DateBound::Start),
        86_399_999
    );

    // Invalid arguments for all new functions return InvalidRevset.
    for bad in [
        "descendants()",
        "children()",
        "parents()",
        "conflicts(@)",
        "empty(@)",
        "merges(@)",
        "mine(@)",
        "files()",
        "files(\"\")",
        "files(\"../escape\")",
        r#"files("..\\escape")"#,
        "files(\"/abs/path\")",
        r#"files("\\abs")"#,
        r#"files("C:\\abs")"#,
        r#"files("c:/abs")"#,
        r#"files("C:rel")"#,
        r#"diff_contains("a1", "..\\escape")"#,
        r#"diff_contains("a1", "C:\\abs")"#,
        "agent(\"\")",
        "after()",
        "before()",
        "after(not-a-date)",
        "before(2026-02-30)",
        "after(2026-13-01)",
        "after(2026)",
    ] {
        let err = resolve_set(&f.repo, &f.idx, bad, &mut ctx).unwrap_err();
        assert!(
            matches!(err, CliError::InvalidRevset(_)),
            "expected InvalidRevset for {bad:?}, got {err:?}"
        );
    }
}

#[test]
fn resolves_remote_tracking_refs_with_local_precedence_and_explicit_disambiguation() {
    use pqvcs_kernel::git::{
        git_object_id, GitCommitRecord, GitObjectType, GitSyncRecord, HeadState, ObjectFormat,
        Origin,
    };

    let mut f = fixture();
    init(&mut f);
    let r0 = revision(&f.repo, ChangeId::random().unwrap(), None, b"r0");
    let r_remote = revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&r0),
        b"remote main",
    );
    let r_local_collision = revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&r0),
        b"local collision",
    );
    let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r_remote), b"wc");

    for rev in [&r0, &r_remote, &r_local_collision] {
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(rev, None),
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new(
        wc.clone(),
        vec![
            (b"main".to_vec(), r0.clone()),
            (b"origin/clash".to_vec(), r_local_collision.clone()),
        ],
    )
    .unwrap();
    let body_r0 = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
        author Test <test@example.invalid> 0 +0000\n\
        committer Test <test@example.invalid> 0 +0000\n\n\
        r0\n"
        .to_vec();
    let git_r0 = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body_r0);
    let rec_r0 = f
        .repo
        .store()
        .put(
            &GitCommitRecord::new(
                git_r0.clone(),
                body_r0,
                r0.clone(),
                Origin::Observed,
                Vec::new(),
            )
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let body_remote = format!(
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
         parent {}\n\
         author Test <test@example.invalid> 0 +0000\n\
         committer Test <test@example.invalid> 0 +0000\n\n\
         remote main\n",
        hex::encode(git_r0.bytes())
    )
    .into_bytes();
    let remote_main_git = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body_remote);
    let rec_main = f
        .repo
        .store()
        .put(
            &GitCommitRecord::new(
                remote_main_git.clone(),
                body_remote,
                r_remote.clone(),
                Origin::Observed,
                Vec::new(),
            )
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let sync = f
        .repo
        .store()
        .put(
            &GitSyncRecord::new(
                ObjectFormat::Sha1,
                HeadState::Attached(b"refs/heads/main".to_vec()),
                vec![
                    (
                        b"refs/remotes/origin/clash".to_vec(),
                        remote_main_git.clone(),
                    ),
                    (b"refs/remotes/origin/main".to_vec(), remote_main_git),
                ],
                vec![rec_r0, rec_main],
                vec![r0.clone(), r_remote.clone()],
            )
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&wc),
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_IMPORT,
        &v,
        &[sync],
        None,
    )
    .unwrap();

    assert_eq!(resolve(&f.repo, &f.idx, "origin/main").unwrap(), r_remote);
    assert_eq!(resolve(&f.repo, &f.idx, "origin/main~1").unwrap(), r0);
    assert_eq!(
        resolve(&f.repo, &f.idx, "remote:origin/main").unwrap(),
        r_remote
    );
    assert_eq!(
        resolve(&f.repo, &f.idx, "refs/remotes/origin/main").unwrap(),
        r_remote
    );

    // Local branch wins on bare collision; explicit remote prefixes disambiguate.
    assert_eq!(
        resolve(&f.repo, &f.idx, "origin/clash").unwrap(),
        r_local_collision
    );
    assert_eq!(
        resolve(&f.repo, &f.idx, "remote:origin/clash").unwrap(),
        r_remote
    );
    assert_eq!(
        resolve(&f.repo, &f.idx, "refs/remotes/origin/clash").unwrap(),
        r_remote
    );

    let mut ctx = NoAuthorContext;
    let range = resolve_set(&f.repo, &f.idx, "origin/main..@", &mut ctx).unwrap();
    assert_eq!(range, [wc].into_iter().collect());
}

#[test]
fn resolves_run_prefix_before_offsets_and_respects_exact_branch_precedence() {
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::record::{
        op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord,
    };

    use crate::keys::Signer;
    use crate::ops::record;

    let mut f = fixture();
    let r0 = init(&mut f);
    let r1 = revision(&f.repo, ChangeId([1; 16]), Some(&r0), b"before run");
    let v1 = view(&r1, Some(&r1));
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&r1),
        None,
    )
    .unwrap();

    let make_agent = |run: [u8; 16]| {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let now = pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock);
        let del = DelegationRecord {
            delegator: f.device.key().key_id(),
            agent_public_key: key.public().clone(),
            workload: b"local:revset-test".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: f.repo.config().repository.to_vec(),
                patterns: vec![b"**".to_vec()],
                actions: vec![ActionType::Land],
            }],
            not_before: now.saturating_sub(1_000),
            expiry: now.saturating_add(3_600_000),
        };
        let delegation = SignedRecord::sign(&del, f.device.key(), Profile::Default).unwrap();
        let delegation_id = delegation.entry_id(f.repo.config().hash);
        Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        }
    };

    let run_a = [0xab, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let run_b = [0xab, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let agent_a = make_agent(run_a);
    let agent_b = make_agent(run_b);

    // Start run_a at v1 (r1), create two changes (r2 -> r3) inside the run, and end at v3 (r3).
    record(
        &f.repo,
        &mut f.idx,
        &agent_a,
        op_type::RUN_START,
        &v1,
        &[],
        None,
    )
    .unwrap();
    let r2 = revision(&f.repo, ChangeId([2; 16]), Some(&r1), b"agent step 1");
    let v2 = view(&r2, Some(&r2));
    record(
        &f.repo,
        &mut f.idx,
        &agent_a,
        op_type::SNAPSHOT,
        &v2,
        std::slice::from_ref(&r2),
        None,
    )
    .unwrap();
    let r3 = revision(&f.repo, ChangeId([3; 16]), Some(&r2), b"agent step 2");
    let v3 = view(&r3, Some(&r3));
    record(
        &f.repo,
        &mut f.idx,
        &agent_a,
        op_type::SNAPSHOT,
        &v3,
        std::slice::from_ref(&r3),
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent_a,
        op_type::RUN_END,
        &v3,
        &[],
        None,
    )
    .unwrap();

    // Start & end run_b sharing prefix "ab" to test ambiguity, and add a branch literally named `run:ab01`.
    let r4 = revision(&f.repo, ChangeId([4; 16]), Some(&r3), b"after runs");
    let v4 = View::new(r4.clone(), vec![(b"main".to_vec(), r4.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent_b,
        op_type::RUN_START,
        &v3,
        &[],
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent_b,
        op_type::SNAPSHOT,
        &v4,
        std::slice::from_ref(&r4),
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent_b,
        op_type::RUN_END,
        &v4,
        &[],
        None,
    )
    .unwrap();

    // Resolve run:ab01, parent offsets, :before, and range.
    assert_eq!(resolve(&f.repo, &f.idx, "run:ab01").unwrap(), r3);
    assert_eq!(resolve(&f.repo, &f.idx, "run:ab01-").unwrap(), r2);
    assert_eq!(resolve(&f.repo, &f.idx, "run:ab01~2").unwrap(), r1);
    assert_eq!(resolve(&f.repo, &f.idx, "run:ab01:before").unwrap(), r1);
    assert_eq!(resolve(&f.repo, &f.idx, "run:ab01:before-").unwrap(), r0);

    let mut ctx = NoAuthorContext;
    let range = resolve_set(&f.repo, &f.idx, "run:ab01:before..run:ab01", &mut ctx).unwrap();
    assert_eq!(range, HashSet::from([r2.clone(), r3.clone()]));

    // Unknown and ambiguous run prefixes return clear errors.
    assert!(matches!(
        resolve(&f.repo, &f.idx, "run:deadbeef"),
        Err(CliError::UnknownRun(_))
    ));
    assert!(matches!(
        resolve(&f.repo, &f.idx, "run:ab"),
        Err(CliError::Kernel(KernelError::InvalidParams(msg))) if msg.contains("ambiguous")
    ));

    // Exact branch named `run:ab01` takes precedence over run lookup.
    let r5 = revision(&f.repo, ChangeId([5; 16]), Some(&r4), b"with run branch");
    let v_branch = View::new(
        r5.clone(),
        vec![
            (b"main".to_vec(), r4.clone()),
            (b"run:ab01".to_vec(), r0.clone()),
        ],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v_branch,
        &[r5],
        None,
    )
    .unwrap();
    assert_eq!(resolve(&f.repo, &f.idx, "run:ab01").unwrap(), r0);
}

#[test]
fn diff_contains_predicate_filters_and_composes_and_validates_args() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::record::op_type;

    use crate::ops::record;

    let mut f = fixture();
    let params = ChunkerParams::default();

    let make_tree = |repo: &Repo, files: &[(&[u8], &[u8])]| -> ObjectId {
        let mut entries = Vec::with_capacity(files.len());
        for (name, content) in files {
            let blob_id = store_file(repo.store(), repo.config().hash, content, &params).unwrap();
            entries.push(TreeEntry {
                name: (*name).to_vec(),
                kind: EntryKind::File,
                target: blob_id,
            });
        }
        let tree = Tree::new(entries).unwrap();
        repo.store().put(&tree.encode().unwrap()).unwrap()
    };

    let make_rev = |repo: &Repo,
                    cid: u8,
                    parent: Option<&ObjectId>,
                    tree: ObjectId,
                    desc: &[u8]|
     -> ObjectId {
        let c = Change {
            id: ChangeId([cid; 16]),
            parents: parent.into_iter().cloned().collect(),
            predecessors: vec![],
            tree,
            description: desc.to_vec(),
            time: u64::from(cid) * 1_000,
        };
        repo.store().put(&c.encode().unwrap()).unwrap()
    };

    // Root revision adds a.rs with `unsafe {` and b.rs with plain text.
    let t0 = make_tree(
        &f.repo,
        &[(b"a.rs", b"unsafe { 1 }\n"), (b"b.rs", b"plain\n")],
    );
    let r0 = make_rev(&f.repo, 1, None, t0, b"root unsafe");
    let v0 = view(&r0, Some(&r0));
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::INIT,
        &v0,
        std::slice::from_ref(&r0),
        None,
    )
    .unwrap();

    // r1 edits only b.rs (a.rs `unsafe {` is unchanged).
    let t1 = make_tree(
        &f.repo,
        &[(b"a.rs", b"unsafe { 1 }\n"), (b"b.rs", b"TODO: fix\n")],
    );
    let r1 = make_rev(&f.repo, 2, Some(&r0), t1, b"todo in b");
    let v1 = view(&r1, Some(&r1));
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&r1),
        None,
    )
    .unwrap();

    // r2 removes `unsafe {` from a.rs.
    let t2 = make_tree(
        &f.repo,
        &[(b"a.rs", b"safe()\n"), (b"b.rs", b"TODO: fix\n")],
    );
    let r2 = make_rev(&f.repo, 3, Some(&r1), t2, b"remove unsafe");
    let v2 = view(&r2, Some(&r2));
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v2,
        std::slice::from_ref(&r2),
        None,
    )
    .unwrap();

    let mut ctx = NoAuthorContext;

    // 1-arg diff_contains matches root addition (r0) and deletion (r2), not r1.
    let unsafe_set = resolve_set(
        &f.repo,
        &f.idx,
        r#"diff_contains("unsafe\\s*\\{")"#,
        &mut ctx,
    )
    .unwrap();
    assert_eq!(unsafe_set, HashSet::from([r0.clone(), r2.clone()]));

    // 2-arg diff_contains restricts to the specified path.
    let unsafe_in_a = resolve_set(
        &f.repo,
        &f.idx,
        r#"diff_contains("unsafe\\s*\\{", "a.rs")"#,
        &mut ctx,
    )
    .unwrap();
    assert_eq!(unsafe_in_a, HashSet::from([r0.clone(), r2.clone()]));

    let unsafe_in_b = resolve_set(
        &f.repo,
        &f.idx,
        r#"diff_contains("unsafe\\s*\\{", "b.rs")"#,
        &mut ctx,
    )
    .unwrap();
    assert!(unsafe_in_b.is_empty());

    // Composes cleanly with description() and set operators.
    let composed = resolve_set(
        &f.repo,
        &f.idx,
        r#"diff_contains("unsafe\\s*\\{") & description("remove")"#,
        &mut ctx,
    )
    .unwrap();
    assert_eq!(composed, HashSet::from([r2.clone()]));

    // Validation: invalid regex -> InvalidPattern; bad path or missing args -> InvalidRevset.
    let bad_re =
        resolve_set(&f.repo, &f.idx, r#"diff_contains("[unclosed")"#, &mut ctx).unwrap_err();
    assert_eq!(bad_re.stable_kind(), "invalid_pattern");

    for bad_expr in [
        "diff_contains()",
        r#"diff_contains("ok", "../escape")"#,
        r#"diff_contains("ok", "/abs")"#,
        r#"diff_contains("ok", "")"#,
        r#"diff_contains("ok", "a.rs", "extra")"#,
    ] {
        let err = resolve_set(&f.repo, &f.idx, bad_expr, &mut ctx).unwrap_err();
        assert_eq!(err.stable_kind(), "invalid_revset", "expr: {bad_expr}");
    }
}

#[test]
fn revset_caret_diagnostics_function_hints_and_symbol_suggestions() {
    let mut f = fixture();
    init(&mut f);
    let empty_t = tree_with_entries(&f.repo, &[]);
    let r0 = rev_with_tree(&f.repo, vec![], empty_t.clone(), b"root", 100);
    let r1 = rev_with_tree(&f.repo, vec![r0.clone()], empty_t, b"work", 200);
    let v = View::new_with_tags(
        r1.clone(),
        vec![(b"main".to_vec(), r1.clone())],
        vec![(b"v1.0.0".to_vec(), r0.clone())],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &v,
        &[r0.clone(), r1.clone()],
        None,
    )
    .unwrap();

    // Also configure a revset alias in local preferences.
    std::fs::write(
        f.repo.dir().join("preferences"),
        "revset-alias.my_work = @\n",
    )
    .unwrap();

    let mut ctx = FullTestContext {
        authors: HashMap::new(),
        mine: HashSet::new(),
        agents: HashMap::new(),
    };

    // 1. Unknown function prints caret underline and Levenshtein suggestion across all 17 functions.
    let err = resolve_set(&f.repo, &f.idx, "ancestrs(@) | mian", &mut ctx).unwrap_err();
    assert_eq!(err.stable_kind(), "invalid_revset");
    let msg = err.to_string();
    assert!(msg.contains("ancestrs(@) | mian"), "{msg}");
    assert!(msg.contains("  ^~~~~~~~"), "{msg}");
    assert!(msg.contains("did you mean 'ancestors'?"), "{msg}");

    let err2 = resolve_set(&f.repo, &f.idx, "@ | descrption(foo)", &mut ctx).unwrap_err();
    let msg2 = err2.to_string();
    assert!(msg2.contains("did you mean 'description'?"), "{msg2}");
    assert!(msg2.contains("      ^~~~~~~~~~"), "{msg2}");

    // 2. Syntax error (unclosed paren) points to the unclosed '(' and escapes control bytes.
    let unclosed = resolve_set(&f.repo, &f.idx, "\x1b | (@", &mut ctx).unwrap_err();
    let umsg = unclosed.to_string();
    assert!(!umsg.contains('\x1b'), "{umsg}");
    assert!(umsg.contains("\\x1b | (@"), "{umsg}");
    assert!(umsg.contains("         ^"), "{umsg}");

    // 3. UnknownRevision suggests closest matching local branch, tag, and alias.
    let branch_err = resolve(&f.repo, &f.idx, "mian").unwrap_err();
    assert_eq!(branch_err.stable_kind(), "unknown_revision");
    assert!(
        branch_err.to_string().contains("did you mean 'main'?"),
        "{branch_err}"
    );

    let tag_err = resolve(&f.repo, &f.idx, "tag:v1.0.1").unwrap_err();
    assert_eq!(tag_err.stable_kind(), "unknown_revision");
    assert!(
        tag_err.to_string().contains("did you mean 'tag:v1.0.0'?"),
        "{tag_err}"
    );

    let alias_err = resolve(&f.repo, &f.idx, "my_wrok").unwrap_err();
    assert_eq!(alias_err.stable_kind(), "unknown_revision");
    assert!(
        alias_err.to_string().contains("did you mean 'my_work'?"),
        "{alias_err}"
    );

    // 4. Remote branch suggestions work via suggest_revision_symbol.
    let mut remotes = BTreeMap::new();
    remotes.insert(b"origin/main".to_vec(), r1);
    let remote_err = unknown_revision_with_suggestion(
        "remote:orgin/main",
        "remote:orgin/main",
        Some(&v),
        &remotes,
        &BTreeMap::new(),
    );
    assert_eq!(remote_err.stable_kind(), "unknown_revision");
    assert!(
        remote_err
            .to_string()
            .contains("did you mean 'remote:origin/main'?"),
        "{remote_err}"
    );
}

#[test]
fn lazy_revset_resolver_skips_prefs_and_mapping_for_builtins_and_shares_loads() {
    use pqvcs_kernel::git::{
        git_object_id, GitCommitRecord, GitObjectType, GitSyncRecord, HeadState, ObjectFormat,
        Origin,
    };

    let mut f = fixture();
    init(&mut f);

    let r0_change = ChangeId::random().unwrap();
    let r0 = revision(&f.repo, r0_change, None, b"r0");
    let r1 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"r1");
    let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r1), b"wc");

    for rev in [&r0, &r1] {
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(rev, None),
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new_with_tags(
        wc.clone(),
        vec![(b"main".to_vec(), r1.clone())],
        vec![(b"v1".to_vec(), r0.clone())],
    )
    .unwrap();

    let body_r0 = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
        author Test <test@example.invalid> 0 +0000\n\
        committer Test <test@example.invalid> 0 +0000\n\n\
        r0\n"
        .to_vec();
    let git_r0 = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body_r0);
    let rec_r0 = f
        .repo
        .store()
        .put(
            &GitCommitRecord::new(
                git_r0.clone(),
                body_r0,
                r0.clone(),
                Origin::Observed,
                Vec::new(),
            )
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let sync = f
        .repo
        .store()
        .put(
            &GitSyncRecord::new(
                ObjectFormat::Sha1,
                HeadState::Attached(b"refs/heads/main".to_vec()),
                vec![
                    (b"refs/heads/main".to_vec(), git_r0.clone()),
                    (b"refs/remotes/origin/main".to_vec(), git_r0),
                ],
                vec![rec_r0],
                vec![r0.clone()],
            )
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&wc),
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_IMPORT,
        &v,
        std::slice::from_ref(&sync),
        None,
    )
    .unwrap();

    let mut env = crate::test_env::EnvGuard::new();
    env.set(
        crate::prefs::CONFIG_HOME_ENV,
        f.repo.root().join("isolated-config-home"),
    );
    std::fs::write(
        f.repo.dir().join("preferences"),
        "revset-alias.prev = @-\nrevset-alias.tip_range = @-..@\n",
    )
    .unwrap();

    let r0_hex_prefix: String = hex::encode(r0.digest()).chars().take(10).collect();
    let r0_change_prefix: String = r0_change.render().chars().take(6).collect();
    let mut ctx = NoAuthorContext;

    // 1. Built-in literals, local branches, tags, and unambiguous prefixes must
    //    never load preferences or decode mapping-cache.
    let mut resolver = RevsetResolver::new(&f.repo, &f.idx);
    assert_eq!(resolver.resolve("@").unwrap(), wc);
    assert_eq!(resolver.resolve("@-").unwrap(), r1);
    assert_eq!(resolver.resolve("@--").unwrap(), r0);
    assert_eq!(resolver.resolve("@~2").unwrap(), r0);
    assert_eq!(resolver.resolve("@^").unwrap(), r1);
    assert_eq!(resolver.resolve("main").unwrap(), r1);
    assert_eq!(resolver.resolve("main-").unwrap(), r0);
    assert_eq!(resolver.resolve("v1").unwrap(), r0);
    assert_eq!(resolver.resolve("tag:v1").unwrap(), r0);
    assert_eq!(resolver.resolve(&r0_hex_prefix).unwrap(), r0);
    assert_eq!(resolver.resolve(&r0_change_prefix).unwrap(), r0);
    assert_eq!(
        resolver.resolve_set("@-..@", &mut ctx).unwrap(),
        HashSet::from([wc.clone()])
    );
    assert_eq!(
        resolver.resolve_set(&r0_hex_prefix, &mut ctx).unwrap(),
        HashSet::from([r0.clone()])
    );
    assert_eq!(
        resolver.resolve_log_set("@", &mut ctx).unwrap(),
        HashSet::from([r0.clone(), r1.clone(), wc.clone()])
    );
    assert_eq!(resolver.prefs_loads(), 0);
    assert_eq!(resolver.mapping_loads(), 0);

    // 2. Resolving aliases loads preferences once and never loads mapping-cache.
    assert_eq!(resolver.resolve("prev").unwrap(), r1);
    assert_eq!(resolver.resolve("prev-").unwrap(), r0);
    assert_eq!(
        resolver.resolve_set("tip_range", &mut ctx).unwrap(),
        HashSet::from([wc.clone()])
    );
    assert_eq!(resolver.prefs_loads(), 1);
    assert_eq!(resolver.mapping_loads(), 0);

    // 3. Resolving remote refs on a fresh resolver loads mapping-cache once and
    //    never loads preferences.
    let mut remote_resolver = RevsetResolver::new(&f.repo, &f.idx);
    assert_eq!(remote_resolver.resolve("origin/main").unwrap(), r0);
    assert_eq!(remote_resolver.resolve("remote:origin/main").unwrap(), r0);
    assert_eq!(
        remote_resolver.resolve("refs/remotes/origin/main").unwrap(),
        r0
    );
    assert_eq!(
        remote_resolver
            .resolve_set("origin/main..@", &mut ctx)
            .unwrap(),
        HashSet::from([r1.clone(), wc.clone()])
    );
    assert_eq!(
        remote_resolver
            .resolve_set("origin/main..@-", &mut ctx)
            .unwrap(),
        HashSet::from([r1.clone()])
    );
    assert_eq!(remote_resolver.mapping_loads(), 1);
    assert_eq!(remote_resolver.prefs_loads(), 0);

    // 4. Shared log --all -r @ loads mapping-cache once and shares remote
    //    branches across all_reachable() and resolve_log_set().
    let mut log_resolver = RevsetResolver::new(&f.repo, &f.idx);
    let all = log_resolver.all_reachable().unwrap();
    assert!(all.contains(&wc));
    let log_set = log_resolver.resolve_log_set("@", &mut ctx).unwrap();
    assert!(log_set.contains(&wc));
    assert_eq!(log_resolver.mapping_loads(), 1);
    assert_eq!(log_resolver.prefs_loads(), 0);

    // 5. Typo recovery loads remotes and aliases on the error path only and
    //    produces the same closest-match suggestion.
    let mut typo_resolver = RevsetResolver::new(&f.repo, &f.idx);
    let err = typo_resolver.resolve("orgin/main").unwrap_err();
    assert_eq!(err.stable_kind(), "unknown_revision");
    assert!(
        err.to_string().contains("did you mean 'origin/main'?"),
        "{err}"
    );
    assert_eq!(typo_resolver.mapping_loads(), 1);
    assert_eq!(typo_resolver.prefs_loads(), 1);
}
