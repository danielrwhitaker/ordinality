use super::*;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_git::bridge_context::{BridgeContext, BridgeContextGitExt};
use pqvcs_cli_git::git::binary::test_support::real_git;
use pqvcs_cli_git::git::sync::fault;
use pqvcs_cli_git::git::{config, index, refs};
use std::fs;

#[test]
fn clean_atomic_export_with_context_skips_config_reload_skip_worktree_and_ref_rescan() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();

    let root = scratch.fixture.repo.root().to_path_buf();
    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let observed =
        refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(&mapping)).unwrap();
    let wc_state = WcState::load(&scratch.fixture.repo).unwrap();
    let bridge_marked = index::bridge_marked(&scratch.fixture.repo).unwrap();

    let mut ctx = BridgeContext::default();
    ctx.set_git(git);
    ctx.set_config(cfg);
    ctx.set_git_state(observed);
    ctx.set_wc_state(wc_state);
    ctx.set_bridge_marked(bridge_marked);

    scratch.save_empty(2);

    config::reset_find_and_read_count();
    index::reset_read_marked_count();
    refs::reset_read_state_count();
    refs::reset_files_state_scan_count();
    pqvcs_cli_core::wc::state::reset_load_count();

    export_with_context(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &mapping,
        Some(&mut ctx),
    )
    .unwrap();

    assert_eq!(
        config::find_and_read_count(),
        0,
        "export_once must reuse cached Git and GitConfig from BridgeContext"
    );
    assert_eq!(
        index::read_marked_count(),
        0,
        "export_once must reuse cached bridge_marked and skip read_marked when mark/unmark are empty"
    );
    assert_eq!(
        refs::read_state_count(),
        0,
        "clean atomic export must derive post-export GitState without calling read_state_with_mapping"
    );
    assert_eq!(
        refs::files_state_scan_count(),
        0,
        "clean atomic export must perform zero full files ref scans"
    );
    assert_eq!(
        pqvcs_cli_core::wc::state::load_count(),
        0,
        "export_once must reuse cached WcState from BridgeContext"
    );

    let updated_mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let sync = updated_mapping.sync_point().expect("sync point recorded");
    assert_eq!(sync.head, HeadState::Attached(b"refs/heads/main".to_vec()));
    let main_hex = scratch.main().expect("refs/heads/main exists");
    let recorded_main = sync
        .refs()
        .iter()
        .find(|(name, _)| name == b"refs/heads/main")
        .map(|(_, id)| hex::encode(id.bytes()));
    assert_eq!(recorded_main.as_deref(), Some(main_hex.as_str()));
}

#[test]
fn clean_atomic_export_with_context_skips_post_export_ref_rescan_on_reftable() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    // Re-initialize .git with the reftable ref backend if supported by Git.
    fs::remove_dir_all(root.join(".git")).unwrap();
    let init = real_git(
        &root,
        &["init", "--ref-format=reftable", "-q", "-b", "main"],
    );
    if !init.status.success() {
        return;
    }
    scratch.git(&["config", "user.name", "Test"]);
    scratch.git(&["config", "user.email", "test@example.com"]);
    let _ = fs::remove_file(scratch.fixture.repo.dir().join("git").join("config-cache"));

    scratch.save_empty(1);
    scratch.export().unwrap();

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    assert!(matches!(cfg.ref_storage, config::RefStorage::Reftable));
    let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let observed =
        refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(&mapping)).unwrap();
    let wc_state = WcState::load(&scratch.fixture.repo).unwrap();
    let bridge_marked = index::bridge_marked(&scratch.fixture.repo).unwrap();

    let mut ctx = BridgeContext::default();
    ctx.set_git(git);
    ctx.set_config(cfg);
    ctx.set_git_state(observed);
    ctx.set_wc_state(wc_state);
    ctx.set_bridge_marked(bridge_marked);

    scratch.save_empty(2);

    config::reset_find_and_read_count();
    index::reset_read_marked_count();
    refs::reset_read_state_count();

    export_with_context(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &mapping,
        Some(&mut ctx),
    )
    .unwrap();

    assert_eq!(config::find_and_read_count(), 0);
    assert_eq!(index::read_marked_count(), 0);
    assert_eq!(
        refs::read_state_count(),
        0,
        "clean atomic export on reftable backend must perform zero post-export read_state_with_mapping scans"
    );
    let updated_mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let sync = updated_mapping.sync_point().expect("sync point recorded");
    let main_hex = scratch.main().expect("refs/heads/main exists");
    let recorded_main = sync
        .refs()
        .iter()
        .find(|(name, _)| name == b"refs/heads/main")
        .map(|(_, id)| hex::encode(id.bytes()));
    assert_eq!(recorded_main.as_deref(), Some(main_hex.as_str()));
}

#[test]
fn split_transaction_and_atomic_head_drift_fall_back_to_read_state_with_mapping() {
    // 1. Split transaction (`fault::split_refs_and_head`) falls back to read_state_with_mapping.
    {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let root = scratch.fixture.repo.root().to_path_buf();
        let git = Git::find(&root).unwrap();
        let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
        let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
        let observed =
            refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(&mapping)).unwrap();
        let mut ctx = BridgeContext::default();
        ctx.set_git(git);
        ctx.set_config(cfg);
        ctx.set_git_state(observed);
        scratch.save_empty(2);

        fault::set(|_| false);
        refs::reset_read_state_count();
        export_with_context(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            &mapping,
            Some(&mut ctx),
        )
        .unwrap();
        fault::clear();
        assert_eq!(
            refs::read_state_count(),
            1,
            "split transaction must fall back to read_state_with_mapping"
        );
    }

    // 2. Concurrent detached HEAD drift without fault::split_refs_and_head is still
    //    detected via the single HEAD check and parks the detached commit.
    {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let root = scratch.fixture.repo.root().to_path_buf();
        let git = Git::find(&root).unwrap();
        let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
        let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
        let observed =
            refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(&mapping)).unwrap();
        let mut ctx = BridgeContext::default();
        ctx.set_git(git);
        ctx.set_config(cfg);
        ctx.set_git_state(observed);
        scratch.save_empty(2);

        let detached = detach_head_on_unbranched_commit_in(&root, "concurrent detached HEAD");
        refs::reset_read_state_count();
        export_with_context(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            &mapping,
            Some(&mut ctx),
        )
        .unwrap();
        assert!(
            refs::read_state_count() >= 1,
            "HEAD drift detected on atomic path must fall back to read_state_with_mapping"
        );
        let view: View = load(
            &scratch.fixture.repo,
            scratch.fixture.idx.current_view().unwrap(),
        )
        .unwrap();
        assert!(
            view.branch(b"parked:HEAD:1").is_some(),
            "concurrent detached HEAD commit must be parked"
        );
        scratch.export().unwrap();
        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/HEAD/1"]))
                .unwrap()
                .trim(),
            detached
        );
    }
}

#[test]
fn export_with_packed_refs_and_packed_objects_probes_replacement_refs_at_most_once() {
    let mut scratch = Scratch::new();
    scratch.save_file(1, b"a.txt", b"v1\n");
    scratch.export().unwrap();

    // Populate packed-refs with tags and pack objects so export must lazily open CatFile.
    for i in 0..10u32 {
        let tag = format!("v0.{i}");
        scratch.git(&["tag", &tag]);
    }
    scratch.git(&["pack-refs", "--all"]);
    scratch.git(&["gc", "--quiet", "--prune=now"]);

    let root = scratch.fixture.repo.root().to_path_buf();
    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let observed =
        refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(&mapping)).unwrap();
    let wc_state = WcState::load(&scratch.fixture.repo).unwrap();
    let bridge_marked = index::bridge_marked(&scratch.fixture.repo).unwrap();

    let mut ctx = BridgeContext::default();
    ctx.set_git(git);
    ctx.set_config(cfg);
    ctx.set_git_state(observed);
    ctx.set_wc_state(wc_state);
    ctx.set_bridge_marked(bridge_marked);

    scratch.save_file(2, b"a.txt", b"v2\n");

    index::reset_replacement_ref_probe_count();
    export_with_context(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &mapping,
        Some(&mut ctx),
    )
    .unwrap();

    assert!(
        index::replacement_ref_probe_count() <= 1,
        "export + index reset must probe replacement refs at most once, got {}",
        index::replacement_ref_probe_count()
    );
    assert_eq!(
        String::from_utf8(scratch.git(&["show", "HEAD:a.txt"])).unwrap(),
        "v2\n"
    );
}

#[test]
fn export_honors_loose_and_packed_replacement_refs() {
    let mut scratch = Scratch::new();
    scratch.save_file(1, b"a.txt", b"alpha\n");
    scratch.export().unwrap();
    let blob_a = String::from_utf8(scratch.git(&["rev-parse", "HEAD:a.txt"]))
        .unwrap()
        .trim()
        .to_owned();

    scratch.save_file(2, b"b.txt", b"beta\n");
    scratch.export().unwrap();
    let blob_b = String::from_utf8(scratch.git(&["rev-parse", "HEAD:b.txt"]))
        .unwrap()
        .trim()
        .to_owned();

    // 1. Loose refs/replace/ triggers fallback during export + index reset.
    scratch.git(&["replace", &blob_a, &blob_b]);
    scratch.save_file(3, b"a.txt", b"alpha\n");
    index::reset_replacement_ref_probe_count();
    scratch.export().unwrap();
    assert!(
        index::replacement_ref_probe_count() <= 1,
        "loose replacement ref export must probe at most once, got {}",
        index::replacement_ref_probe_count()
    );
    assert_eq!(
        String::from_utf8(scratch.git(&["show", "HEAD:a.txt"])).unwrap(),
        "beta\n"
    );

    // 2. Packed refs/replace/ (after `git pack-refs --all`) still triggers fallback.
    scratch.git(&["pack-refs", "--all"]);
    let packed_refs =
        fs::read_to_string(scratch.fixture.repo.root().join(".git").join("packed-refs")).unwrap();
    assert!(
        packed_refs.contains(" refs/replace/"),
        "expected packed-refs to contain refs/replace/"
    );
    scratch.save_file(4, b"a.txt", b"alpha\n");
    index::reset_replacement_ref_probe_count();
    scratch.export().unwrap();
    assert!(
        index::replacement_ref_probe_count() <= 1,
        "packed replacement ref export must probe at most once, got {}",
        index::replacement_ref_probe_count()
    );
    assert_eq!(
        String::from_utf8(scratch.git(&["show", "HEAD:a.txt"])).unwrap(),
        "beta\n"
    );
}
