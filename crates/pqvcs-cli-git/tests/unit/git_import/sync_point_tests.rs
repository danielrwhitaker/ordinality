use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_git::git::import::{
    has_pending_import, has_pending_import_with_mapping, import, import_with_context_and_policy,
};
use pqvcs_cli_git::git::GitUnavailablePolicy;
use pqvcs_cli_git::git::{colocate, mapping, refs};
use pqvcs_kernel::git::{GitCommitRecord, GitId, ObjectFormat, Origin};
use pqvcs_kernel::hash::ObjectId;
use std::fs;

fn git(root: &std::path::Path, args: &[&str]) -> Vec<u8> {
    let out = real_git(root, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out.stdout
}

fn root(f: &pqvcs_cli_core::ops::test_support::Fixture) -> std::path::PathBuf {
    f._dir.0.clone()
}

fn init_git(f: &pqvcs_cli_core::ops::test_support::Fixture) {
    let root = root(f);
    git(&root, &["init", "-q"]);
    git(&root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
}

#[test]
fn steady_state_drift_checks_and_import_skip_full_mapping_decode_with_10000_commits() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);
    fs::write(repo_root.join("hello.txt"), "hello\n").unwrap();
    git(&repo_root, &["add", "hello.txt"]);
    git(&repo_root, &["commit", "-qm", "initial"]);

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    // Populate mapping-cache with 10,000 extra mapped commits while preserving
    // the real sync_count, last_sync_id, and sync_point.
    let mut large = mapping::load(&f.repo, &f.idx).unwrap();
    let alg = f.repo.config().hash;
    for i in 0u32..10_000 {
        let mut git_bytes = [0u8; 20];
        git_bytes[..4].copy_from_slice(&i.to_le_bytes());
        git_bytes[4] = 0x77;
        let git_id = GitId::new(ObjectFormat::Sha1, &git_bytes).unwrap();
        let rev_id = ObjectId::of_encoded(alg, format!("synth-rev-{i}").as_bytes());
        let rec_id = ObjectId::of_encoded(alg, format!("synth-rec-{i}").as_bytes());
        let commit = GitCommitRecord::new(
            git_id,
            b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\n\nsynth\n".to_vec(),
            rev_id,
            Origin::Observed,
            vec![],
        )
        .unwrap();
        large.add_commit(&rec_id, &commit);
    }
    let sync_count = f.idx.git_sync_entries().len() as u64;
    let (_, last_sync_id) = f.idx.git_sync_entries().last().unwrap();
    mapping::write_cache_for_test(&f.repo, sync_count, last_sync_id, &large).unwrap();

    let cache_path = f.repo.dir().join("git").join("mapping-cache");
    let cache_len = fs::metadata(&cache_path).unwrap().len() as usize;
    assert!(cache_len > 1_500_000);

    // 1. Steady-state has_pending_import reads only the header prefix and accesses
    //    .ord/git/config at most once.
    mapping::reset_cache_read_counts();
    colocate::reset_config_access_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(colocate::config_access_count(), 1);
    assert_eq!(mapping::header_cache_read_count(), 1);
    assert_eq!(mapping::full_cache_read_count(), 0);
    assert!(mapping::last_header_read_bytes() < 1024);

    // 2. Steady-state import_with_context skips full Mapping decoding.
    mapping::reset_cache_read_counts();
    let mut ctx = pqvcs_cli_git::bridge_context::BridgeContext::default();
    let summary = import_with_context_and_policy(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut ctx,
        GitUnavailablePolicy::WarnAndContinue,
    )
    .unwrap();
    assert_eq!(summary.commits, 0);
    assert_eq!(mapping::header_cache_read_count(), 1);
    assert_eq!(mapping::full_cache_read_count(), 0);
    assert!(ctx.mapping(&f.idx).is_none());

    // 3. Reusing an already-loaded Mapping (as in `ord git mapping`) performs zero extra cache reads.
    mapping::reset_cache_read_counts();
    let loaded = mapping::load_read_only(&f.repo, &f.idx).unwrap();
    assert_eq!(mapping::full_cache_read_count(), 1);
    assert_eq!(mapping::header_cache_read_count(), 0);
    assert!(!has_pending_import_with_mapping(&f.repo, &f.idx, &loaded).unwrap());
    assert_eq!(mapping::full_cache_read_count(), 1);
    assert_eq!(mapping::header_cache_read_count(), 0);

    // 4. Advance Git (drift): has_pending_import still uses only the header prefix,
    //    has_pending_import_with_mapping detects drift with zero cache reads, and
    //    import lazily loads the full Mapping to import the new commit.
    fs::write(repo_root.join("hello.txt"), "updated\n").unwrap();
    git(&repo_root, &["add", "hello.txt"]);
    git(&repo_root, &["commit", "-qm", "second"]);

    mapping::reset_cache_read_counts();
    assert!(has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(mapping::header_cache_read_count(), 1);
    assert_eq!(mapping::full_cache_read_count(), 0);

    mapping::reset_cache_read_counts();
    assert!(has_pending_import_with_mapping(&f.repo, &f.idx, &loaded).unwrap());
    assert_eq!(mapping::header_cache_read_count(), 0);
    assert_eq!(mapping::full_cache_read_count(), 0);

    mapping::reset_cache_read_counts();
    let mut drift_ctx = pqvcs_cli_git::bridge_context::BridgeContext::default();
    let imported = import_with_context_and_policy(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut drift_ctx,
        GitUnavailablePolicy::WarnAndContinue,
    )
    .unwrap();
    assert_eq!(imported.commits, 1);
    assert_eq!(mapping::header_cache_read_count(), 1);
    assert_eq!(mapping::full_cache_read_count(), 1);
}

#[test]
fn packed_lightweight_tag_verifies_from_sync_point_without_loading_full_mapping() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);
    fs::write(repo_root.join("a.txt"), "first\n").unwrap();
    git(&repo_root, &["add", "a.txt"]);
    git(&repo_root, &["commit", "-qm", "first"]);
    git(&repo_root, &["tag", "v1.0"]);

    fs::write(repo_root.join("a.txt"), "second\n").unwrap();
    git(&repo_root, &["add", "a.txt"]);
    git(&repo_root, &["commit", "-qm", "second"]);
    // Pack objects so `v1.0`'s target commit is packed and not pointed to by any branch.
    git(&repo_root, &["repack", "-a", "-d", "-q"]);

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    // Ensure mapping-cache is populated.
    let _ = mapping::load(&f.repo, &f.idx).unwrap();

    mapping::reset_cache_read_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(mapping::header_cache_read_count(), 1);
    assert_eq!(mapping::full_cache_read_count(), 0);
    assert_eq!(refs::files_state_scan_count(), 1);

    // Legacy v1 cache file falls back transparently without modifying mapping-cache.
    let cache_path = f.repo.dir().join("git").join("mapping-cache");
    let mut v1 = fs::read(&cache_path).unwrap();
    v1[7] = 1;
    fs::write(&cache_path, &v1).unwrap();
    mapping::reset_cache_read_counts();
    colocate::reset_config_access_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(colocate::config_access_count(), 1);
    assert_eq!(fs::read(&cache_path).unwrap(), v1);
}

#[test]
fn has_pending_import_handles_missing_corrupt_and_non_regular_bridge_config() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);
    fs::write(repo_root.join("file.txt"), "one\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "one"]);

    init(&mut f);
    // 1. Missing .ord/git/config -> not colocated, returns Ok(false) with 1 access.
    colocate::reset_config_access_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(colocate::config_access_count(), 1);

    // 2. Valid colocated repo -> Ok(false) when synced (cached and cache miss), 1 access each.
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    let _ = mapping::load(&f.repo, &f.idx).unwrap();
    mapping::reset_cache_read_counts();
    colocate::reset_config_access_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(colocate::config_access_count(), 1);
    assert_eq!(mapping::header_cache_read_count(), 1);
    assert_eq!(mapping::full_cache_read_count(), 0);

    let cache_path = f.repo.dir().join("git").join("mapping-cache");
    let _ = fs::remove_file(&cache_path);
    colocate::reset_config_access_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(colocate::config_access_count(), 1);

    // 3. Malformed .ord/git/config -> returns Err(CliError::GitData(_)) with 1 access.
    let cfg_path = colocate::config_path(&f.repo);
    let original_cfg = fs::read(&cfg_path).unwrap();
    fs::write(&cfg_path, b"not valid bridge config\n").unwrap();
    colocate::reset_config_access_count();
    assert!(matches!(
        has_pending_import(&f.repo, &f.idx),
        Err(pqvcs_cli_core::CliError::GitData(_))
    ));
    assert_eq!(colocate::config_access_count(), 1);

    // 4. Non-regular .ord/git/config (directory) -> returns Err(CliError::GitData(_)) with 1 access.
    fs::remove_file(&cfg_path).unwrap();
    fs::create_dir(&cfg_path).unwrap();
    colocate::reset_config_access_count();
    assert!(matches!(
        has_pending_import(&f.repo, &f.idx),
        Err(pqvcs_cli_core::CliError::GitData(_))
    ));
    assert_eq!(colocate::config_access_count(), 1);

    // Restore valid config and verify drift detection still works with 1 access.
    fs::remove_dir(&cfg_path).unwrap();
    fs::write(&cfg_path, &original_cfg).unwrap();
    fs::write(repo_root.join("file.txt"), "two\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "two"]);
    colocate::reset_config_access_count();
    assert!(has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(colocate::config_access_count(), 1);
}
