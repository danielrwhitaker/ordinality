use super::{
    fixture, init, op_type, record, resolve_with_metadata, rev_with_tree, tree_with_entries, View,
};

#[test]
fn resolve_with_metadata_identifies_live_working_copy_tip_only() {
    let mut f = fixture();
    init(&mut f);
    let empty_t = tree_with_entries(&f.repo, &[]);
    let r0 = rev_with_tree(&f.repo, vec![], empty_t.clone(), b"root", 1);
    let r1 = rev_with_tree(&f.repo, vec![r0.clone()], empty_t.clone(), b"first", 2);
    let r2 = rev_with_tree(&f.repo, vec![r1.clone()], empty_t, b"second", 3);

    // Point local branch `main` at the exact same revision as `@` to prove
    // branch names do not request a working-copy scan even when equal to `@`.
    for rev in [&r0, &r1, &r2] {
        let snap_v = View::new(rev.clone(), vec![]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &snap_v,
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new(r2.clone(), vec![(b"main".to_vec(), r2.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::BRANCH,
        &v,
        &[],
        None,
    )
    .unwrap();

    std::fs::write(
        f.repo.dir().join("preferences"),
        "revset-alias.cur = @\nrevset-alias.cur2 = cur\nrevset-alias.prev = @-\n",
    )
    .unwrap();

    // `@` and aliases that expand to `@` request a working-copy scan.
    for expr in ["@", "cur", "cur2"] {
        let resolved =
            resolve_with_metadata(&f.repo, f.repo.store(), &f.idx, Some(&v), expr).unwrap();
        assert_eq!(resolved.id, r2, "expr={expr}");
        assert!(resolved.targets_working_copy, "expected WC scan for {expr}");
    }

    // Parent offsets (`@-`, `@~1`, `@^1`, `cur~1`, `prev`), branch names, and
    // hex IDs do NOT request a working-copy scan.
    let hex_r2 = hex::encode(r2.digest())[..12].to_owned();
    for (expr, expected_id) in [
        ("@-", &r1),
        ("@~1", &r1),
        ("@^1", &r1),
        ("@~2", &r0),
        ("cur~1", &r1),
        ("cur-", &r1),
        ("prev", &r1),
        ("main", &r2),
        (hex_r2.as_str(), &r2),
    ] {
        let resolved =
            resolve_with_metadata(&f.repo, f.repo.store(), &f.idx, Some(&v), expr).unwrap();
        assert_eq!(&resolved.id, expected_id, "expr={expr}");
        assert!(
            !resolved.targets_working_copy,
            "did not expect WC scan for {expr}"
        );
    }
}
