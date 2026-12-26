use super::*;
use pqvcs_cli_git::git::attributes::take_disk_attribute_reads;
use pqvcs_cli_git::git::import::{convert_git_tree, OverlayTreeCaches};

fn commit_and_tree_ids(root: &std::path::Path, rev: &str) -> (GitId, GitId) {
    let commit_hex = text(&git(root, &["rev-parse", rev]));
    let tree_hex = text(&git(root, &["rev-parse", &format!("{rev}^{{tree}}")]));
    (parse_git_id(&commit_hex), parse_git_id(&tree_hex))
}

#[test]
fn overlay_tree_reuses_session_caches_and_prunes_unchanged_subtrees() {
    let (f, _env) = start_repo("overlay_tree_reuses_session_caches");
    let root = root(&f);
    let dir_count = 24usize;
    for i in 0..dir_count {
        let dir = root.join(format!("d{i:02}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("base {i}\n")).unwrap();
    }
    git(&root, &["add", "."]);
    let base_hex = commit_empty(&f, "base");

    let candidate_count = 4usize;
    let mut candidates = Vec::with_capacity(candidate_count);
    for step in 0..candidate_count {
        git(
            &root,
            &["checkout", "-q", "-B", &format!("cand-{step}"), &base_hex],
        );
        let rel = format!("d{step:02}/file.txt");
        fs::write(root.join(&rel), format!("candidate {step}\n")).unwrap();
        git(&root, &["add", &rel]);
        let cand_hex = commit_empty(&f, &format!("candidate {step}"));
        candidates.push(commit_and_tree_ids(&root, &cand_hex));
    }
    let (base_commit, base_tree) = commit_and_tree_ids(&root, &base_hex);

    let git_bin = Git::find(f.repo.root()).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let mut caches = OverlayTreeCaches::new(f.repo.store(), &f.repo, &cfg).unwrap();

    let _ = take_parsed_git_tree_misses();
    let _ = take_tree_budget_reads();
    let _ = take_attribute_probe_tree_reads();
    let _ = take_disk_attribute_reads();

    let base_converted = convert_git_tree(
        f.repo.store(),
        &f.repo,
        &git_bin,
        &cfg,
        &mut reader,
        &base_tree,
        None,
        &base_commit,
        &mut caches,
    )
    .unwrap();

    let expected_disk_reads = 1 + usize::from(cfg.attributes_file.is_some());
    assert_eq!(
        take_disk_attribute_reads(),
        expected_disk_reads,
        "base conversion should read disk attribute files once"
    );

    let _ = take_parsed_git_tree_misses();
    let _ = take_tree_budget_reads();
    let _ = take_attribute_probe_tree_reads();
    let _ = take_disk_attribute_reads();

    let mut converted_candidates = Vec::with_capacity(candidate_count);
    for (cand_commit, cand_tree) in &candidates {
        let converted = convert_git_tree(
            f.repo.store(),
            &f.repo,
            &git_bin,
            &cfg,
            &mut reader,
            cand_tree,
            Some(&base_converted),
            cand_commit,
            &mut caches,
        )
        .unwrap();
        converted_candidates.push(converted);
    }

    assert_eq!(
        take_disk_attribute_reads(),
        0,
        "candidate conversions must reuse cached disk attribute files"
    );
    let parsed_misses = take_parsed_git_tree_misses();
    assert_eq!(
        parsed_misses,
        candidate_count * 2,
        "each candidate should only parse its root and 1 changed subtree (got {parsed_misses})"
    );
    let budget_reads = take_tree_budget_reads();
    assert_eq!(
        budget_reads,
        candidate_count * 2,
        "each candidate should only budget-walk its root and 1 changed subtree (got {budget_reads})"
    );
    let probe_reads = take_attribute_probe_tree_reads();
    assert!(
        probe_reads <= candidate_count * 4,
        "attribute probing should prune all {dir_count} unchanged sibling subtrees (got {probe_reads})"
    );

    // Verify cached conversion matches a fresh uncached conversion bit-for-bit.
    for ((cand_commit, cand_tree), cached) in candidates.iter().zip(&converted_candidates) {
        let mut fresh_caches = OverlayTreeCaches::new(f.repo.store(), &f.repo, &cfg).unwrap();
        let fresh = convert_git_tree(
            f.repo.store(),
            &f.repo,
            &git_bin,
            &cfg,
            &mut reader,
            cand_tree,
            None,
            cand_commit,
            &mut fresh_caches,
        )
        .unwrap();
        assert_eq!(cached.tree, fresh.tree);
    }
}

#[test]
fn overlay_tree_rechecks_changed_gitattributes_and_rejects_delegated_rules() {
    let (f, _env) = start_repo("overlay_tree_changed_attrs_and_delegated");
    let root = root(&f);
    fs::create_dir_all(root.join("a")).unwrap();
    fs::write(root.join("a/file.txt"), b"hello\n").unwrap();
    fs::create_dir_all(root.join("b")).unwrap();
    fs::write(root.join("b/file.txt"), b"world\n").unwrap();
    let sibling_count = 16usize;
    for i in 0..sibling_count {
        let dir = root.join(format!("s{i:02}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("f.txt"), format!("sibling {i}\n")).unwrap();
    }
    git(&root, &["add", "."]);
    let base_hex = commit_empty(&f, "base");

    // Candidate 1: adds a/.gitattributes changing EOL conversion for a/file.txt
    // without modifying a/file.txt itself.
    git(&root, &["checkout", "-q", "-B", "cand-attr", &base_hex]);
    fs::write(root.join("a/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    git(&root, &["add", "a/.gitattributes"]);
    let attr_cand_hex = commit_empty(&f, "add eol=crlf in a/");

    // Candidate 2: introduces a delegated filter rule in b/.gitattributes.
    git(&root, &["checkout", "-q", "-B", "cand-filter", &base_hex]);
    fs::write(root.join("b/.gitattributes"), b"*.txt filter=lfs\n").unwrap();
    git(&root, &["add", "b/.gitattributes"]);
    let filter_cand_hex = commit_empty(&f, "add delegated filter in b/");

    let (base_commit, base_tree) = commit_and_tree_ids(&root, &base_hex);
    let (attr_commit, attr_tree) = commit_and_tree_ids(&root, &attr_cand_hex);
    let (filter_commit, filter_tree) = commit_and_tree_ids(&root, &filter_cand_hex);

    let git_bin = Git::find(f.repo.root()).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let mut caches = OverlayTreeCaches::new(f.repo.store(), &f.repo, &cfg).unwrap();

    let base_converted = convert_git_tree(
        f.repo.store(),
        &f.repo,
        &git_bin,
        &cfg,
        &mut reader,
        &base_tree,
        None,
        &base_commit,
        &mut caches,
    )
    .unwrap();

    let _ = take_parsed_git_tree_misses();
    let _ = take_attribute_probe_tree_reads();

    let attr_converted = convert_git_tree(
        f.repo.store(),
        &f.repo,
        &git_bin,
        &cfg,
        &mut reader,
        &attr_tree,
        Some(&base_converted),
        &attr_commit,
        &mut caches,
    )
    .unwrap();

    // Unchanged sibling subtrees should still be pruned even when a/.gitattributes changed.
    let probe_reads = take_attribute_probe_tree_reads();
    assert!(
        probe_reads < sibling_count,
        "changing a/.gitattributes must still prune unchanged sibling subtrees (got {probe_reads})"
    );
    assert_eq!(
        take_parsed_git_tree_misses(),
        2,
        "only root and changed directory a/ should be newly parsed"
    );

    // a/file.txt must have been re-converted with CRLF and match a fresh conversion.
    let base_flat = flat(&f, &base_converted.tree);
    let attr_flat = flat(&f, &attr_converted.tree);
    assert_ne!(
        base_flat[b"a/file.txt".as_slice()].target,
        attr_flat[b"a/file.txt".as_slice()].target,
        "changing a/.gitattributes must re-convert a/file.txt"
    );
    let mut fresh_caches = OverlayTreeCaches::new(f.repo.store(), &f.repo, &cfg).unwrap();
    let fresh_attr = convert_git_tree(
        f.repo.store(),
        &f.repo,
        &git_bin,
        &cfg,
        &mut reader,
        &attr_tree,
        None,
        &attr_commit,
        &mut fresh_caches,
    )
    .unwrap();
    assert_eq!(attr_converted.tree, fresh_attr.tree);

    // Candidate 2 introducing a delegated rule must be rejected with CliError::GitData.
    let err = convert_git_tree(
        f.repo.store(),
        &f.repo,
        &git_bin,
        &cfg,
        &mut reader,
        &filter_tree,
        Some(&base_converted),
        &filter_commit,
        &mut caches,
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::GitData(_)),
        "delegated rule in candidate must return CliError::GitData, got {err:?}"
    );
}
