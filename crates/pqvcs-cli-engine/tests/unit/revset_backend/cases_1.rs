use super::*;

#[test]
fn resolves_run_prefix_before_offsets_and_respects_exact_branch_precedence() {
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::record::{
        op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord,
    };

    use pqvcs_cli_core::keys::Signer;
    use pqvcs_cli_core::ops::record;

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

    use pqvcs_cli_core::ops::record;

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
