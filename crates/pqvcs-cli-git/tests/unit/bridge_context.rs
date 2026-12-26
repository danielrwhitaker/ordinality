use std::fs;
use std::path::PathBuf;

use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};
use pqvcs_cli_core::wc::ignore::ExcludeSource;

use pqvcs_cli_git::bridge_context::{git_wc_rules, git_wc_rules_read_only, BridgeContext};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_git::git::{colocate, sync};

fn init_colocated() -> (Fixture, EnvGuard, PathBuf) {
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    env.remove("ORD_GIT");
    init(&mut f);
    let init_git = real_git(
        f.repo.root(),
        &["init", "--quiet", "--template=", "-b", "main"],
    );
    assert!(init_git.status.success(), "{init_git:?}");
    colocate::colocate(&f.repo).unwrap();
    (f, env, home)
}

#[test]
fn git_wc_rules_populates_git_config_and_excludes_from_warm_cache() {
    let (f, _env, home) = init_colocated();

    let custom_ignore = home.join("my-excludes");
    fs::write(&custom_ignore, b"*.tmp\n").unwrap();

    let set_excludes = real_git(
        f.repo.root(),
        &[
            "config",
            "core.excludesFile",
            custom_ignore.to_str().unwrap(),
        ],
    );
    assert!(set_excludes.status.success(), "{set_excludes:?}");

    // Warm the config-cache first.
    let mut first_ctx = BridgeContext::default();
    let _ = git_wc_rules(&f.repo, Some(&mut first_ctx)).unwrap();
    assert!(f.repo.dir().join("git").join("config-cache").exists());

    // Fresh BridgeContext should hit warm config-cache and populate both
    // `git` and `config`, plus `rules.excludes` and cached probes.
    let mut ctx = BridgeContext::default();
    let rules = git_wc_rules(&f.repo, Some(&mut ctx)).unwrap();
    assert!(
        ctx.git().is_some(),
        "warm cache hit must populate BridgeContext.git"
    );
    assert!(
        ctx.config().is_some(),
        "warm cache hit must populate BridgeContext.config"
    );
    let excludes = rules
        .excludes
        .expect("colocated git_wc_rules must populate pre-resolved excludes");
    assert_eq!(
        excludes,
        vec![
            (ExcludeSource::ExcludesFile, custom_ignore),
            (
                ExcludeSource::InfoExclude,
                f.repo.root().join(".git").join("info").join("exclude"),
            ),
        ]
    );
}

#[test]
fn bridge_context_invalidates_export_pending_on_start_resume_and_finish() {
    let (mut f, _env, _home) = init_colocated();
    let marker = f.repo.dir().join("git").join("export-pending");
    let mut ctx = BridgeContext::default();

    // Initially absent and cached as false.
    assert!(!ctx.export_pending(&f.repo));
    assert_eq!(ctx.cached_export_pending(), Some(false));

    // 1. Export starts: invalidate_export_pending clears cached state so a
    //    newly written marker is observed.
    fs::write(&marker, b"format = 1\n").unwrap();
    ctx.invalidate_export_pending();
    assert_eq!(ctx.cached_export_pending(), None);
    assert!(ctx.export_pending(&f.repo));
    assert_eq!(ctx.cached_export_pending(), Some(true));

    // 2. Export resumes: resume_export_with_context invalidates cached
    //    export-pending even if the marker fails to parse mid-resume.
    let _ = sync::resume_export_with_context(&f.repo, &mut f.idx, &f.device, &mut ctx);
    assert_eq!(
        ctx.cached_export_pending(),
        None,
        "resume_export_with_context must invalidate cached export-pending when marker is present"
    );

    // Re-populate cache as true, then remove marker and finish export.
    assert!(ctx.export_pending(&f.repo));
    assert_eq!(ctx.cached_export_pending(), Some(true));
    fs::remove_file(&marker).unwrap();

    // 3. Export finishes: invalidate_after_export clears cached export-pending.
    ctx.invalidate_after_export();
    assert_eq!(ctx.cached_export_pending(), None);
    assert!(!ctx.export_pending(&f.repo));
    assert_eq!(ctx.cached_export_pending(), Some(false));
}

#[test]
fn git_wc_rules_propagates_core_ignorecase_true_and_false() {
    let (f, _env, _home) = init_colocated();

    let set_true = real_git(f.repo.root(), &["config", "core.ignorecase", "true"]);
    assert!(set_true.status.success(), "{set_true:?}");

    // Cold read + cache write.
    let mut ctx = BridgeContext::default();
    let rules = git_wc_rules(&f.repo, Some(&mut ctx)).unwrap();
    assert!(
        rules.ignore_case,
        "git_wc_rules must propagate core.ignorecase = true"
    );

    // Warm cache hit via fresh BridgeContext and read-only path.
    let mut warm_ctx = BridgeContext::default();
    let warm_rules = git_wc_rules(&f.repo, Some(&mut warm_ctx)).unwrap();
    assert!(
        warm_rules.ignore_case,
        "warm cache hit must preserve core.ignorecase = true"
    );
    let ro_rules = git_wc_rules_read_only(&f.repo).unwrap();
    assert!(
        ro_rules.ignore_case,
        "git_wc_rules_read_only must propagate core.ignorecase = true"
    );

    // Explicit `core.ignorecase = false` override.
    let set_false = real_git(f.repo.root(), &["config", "core.ignorecase", "false"]);
    assert!(set_false.status.success(), "{set_false:?}");

    let rules_false = git_wc_rules(&f.repo, None).unwrap();
    assert!(
        !rules_false.ignore_case,
        "git_wc_rules must honor explicit core.ignorecase = false"
    );
    let ro_rules_false = git_wc_rules_read_only(&f.repo).unwrap();
    assert!(
        !ro_rules_false.ignore_case,
        "git_wc_rules_read_only must honor explicit core.ignorecase = false"
    );
}

#[test]
fn bridge_context_caches_in_progress_until_export_invalidation() {
    let f = fixture();
    let git_dir = f.repo.root().join(".git");
    fs::create_dir_all(&git_dir).unwrap();

    let mut ctx = BridgeContext::default();
    assert_eq!(ctx.in_progress(&git_dir).unwrap(), None);

    // Creating MERGE_HEAD while cached returns the cached `None` until invalidated.
    fs::write(
        git_dir.join("MERGE_HEAD"),
        b"0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    assert_eq!(ctx.in_progress(&git_dir).unwrap(), None);

    ctx.invalidate_after_export();
    assert_eq!(ctx.in_progress(&git_dir).unwrap(), Some("merge"));
}
