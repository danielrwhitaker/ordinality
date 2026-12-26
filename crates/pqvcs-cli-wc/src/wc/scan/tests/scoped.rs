use super::*;

#[test]
fn path_scope_prunes_walk_honors_gitignore_and_preserves_unscoped_entries() {
    let mut f = setup();
    write(&f, ".gitignore", b"*.ignored\n");
    write(&f, "d0/.gitignore", b"local.tmp\n");
    write(&f, "d0/s0/target.txt", b"v1");
    write(&f, "d0/s1/sibling.txt", b"s1-v1");
    write(&f, "d1/other.txt", b"d1-v1");
    let _ = snap(&mut f);

    // Modify files both inside and outside `d0/s0/target.txt`, plus add ignored
    // files under `d0/s0/`.
    write(&f, "d0/s0/target.txt", b"v2");
    write(&f, "d0/s0/skip.ignored", b"root-ignored");
    write(&f, "d0/s0/local.tmp", b"ancestor-ignored");
    write(&f, "d0/s1/sibling.txt", b"s1-modified-out-of-scope");
    fs::remove_file(root(&f).join("d1/other.txt")).unwrap();
    write(&f, "d1/new_unscoped.txt", b"unscoped-new");

    // Scope to `d0/s0` and verify only files inside `d0/s0` are opened.
    reset_file_open_count();
    let overlay = crate::wc::overlay::ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let scan = scan_revision_with_store_scoped(
        &f.repo,
        &f.idx,
        &[],
        &[b"d0/s0".to_vec()],
        &overlay,
        GitWcRules::default(),
    )
    .unwrap();
    // Only `d0/s0/target.txt` was opened (not `d0/s1/sibling.txt` or `d1/new_unscoped.txt`).
    assert_eq!(file_open_count(), 1);
    let snapshot_tree = scan.snapshot_tree.expect("snapshot tree");
    // Scoped target reflects the live edit.
    assert_eq!(
        read_file(
            &overlay,
            &snapshot_tree.entries[b"d0/s0/target.txt".as_slice()].target
        )
        .unwrap(),
        b"v2"
    );
    // Ancestor `.gitignore` rules are honored inside the scoped directory.
    assert!(!snapshot_tree
        .entries
        .contains_key(b"d0/s0/skip.ignored".as_slice()));
    assert!(!snapshot_tree
        .entries
        .contains_key(b"d0/s0/local.tmp".as_slice()));
    // Non-scoped tracked entries stay untouched from `old` even when modified/deleted on disk.
    assert_eq!(
        read_file(
            &overlay,
            &snapshot_tree.entries[b"d0/s1/sibling.txt".as_slice()].target
        )
        .unwrap(),
        b"s1-v1"
    );
    assert_eq!(
        read_file(
            &overlay,
            &snapshot_tree.entries[b"d1/other.txt".as_slice()].target
        )
        .unwrap(),
        b"d1-v1"
    );
    assert!(!snapshot_tree
        .entries
        .contains_key(b"d1/new_unscoped.txt".as_slice()));
}

#[test]
fn path_scope_respects_case_insensitive_name_folding_and_max_new_file_size() {
    let mut f = setup();
    let mut cfg = f.repo.config().clone();
    cfg.case_insensitive = true;
    cfg.max_new_file_size = 16;
    f.repo.write_config(cfg).unwrap();

    write(&f, "Src/App.txt", b"old");
    write(&f, "Other/Keep.txt", b"keep");
    let _ = snap(&mut f);

    write(&f, "Src/App.txt", b"updated");
    write(&f, "Src/BigNew.bin", &[9u8; 64]);
    write(&f, "Other/Keep.txt", b"modified-outside-scope");

    let overlay = crate::wc::overlay::ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    // Pass lowercase `src` scope to match `Src/` under case-insensitive folding.
    let scan = scan_revision_with_store_scoped(
        &f.repo,
        &f.idx,
        &[],
        &[b"src".to_vec()],
        &overlay,
        GitWcRules::default(),
    )
    .unwrap();
    let snapshot_tree = scan.snapshot_tree.expect("snapshot tree");
    assert_eq!(
        read_file(
            &overlay,
            &snapshot_tree.entries[b"Src/App.txt".as_slice()].target
        )
        .unwrap(),
        b"updated"
    );
    // `path_scope` does not bypass `max_new_file_size`.
    assert!(!snapshot_tree
        .entries
        .contains_key(b"Src/BigNew.bin".as_slice()));
    assert_eq!(scan.report.too_large.len(), 1);
    assert_eq!(scan.report.too_large[0].0, b"Src/BigNew.bin");
    // Unscoped `Other/Keep.txt` remains at its persisted value.
    assert_eq!(
        read_file(
            &overlay,
            &snapshot_tree.entries[b"Other/Keep.txt".as_slice()].target
        )
        .unwrap(),
        b"keep"
    );
}
