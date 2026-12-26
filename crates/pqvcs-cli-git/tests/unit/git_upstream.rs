use std::fs;
use std::path::Path;

#[cfg(not(windows))]
use pqvcs_cli_git::git::binary::test_support::shell_quote;
use pqvcs_cli_git::git::binary::test_support::{
    fake_git, isolate_git_env, real_git, EnvGuard, TestDir,
};
use pqvcs_cli_git::git::binary::{find_on_path, Git};
use pqvcs_cli_git::git::config::{AutoCrlf, Eol, GitConfig, RefStorage};
use pqvcs_cli_git::git::refs;
use pqvcs_cli_git::git::upstream::{
    count_ahead_behind_loose, observe_upstream, resolve_upstream_from_config, ConfigUpstream,
    UpstreamStatus, DEFAULT_WALK_BUDGET,
};
use pqvcs_kernel::git::{GitId, ObjectFormat};

fn git(root: &Path, args: &[&str]) -> Vec<u8> {
    let out = real_git(root, args);
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: {}",
        root.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn git_with_date(root: &Path, args: &[&str], timestamp: u64) {
    let ts = format!("{timestamp} +0000");
    let exe = find_on_path().unwrap();
    let out = std::process::Command::new(exe)
        .args(args)
        .current_dir(root)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .env("GIT_AUTHOR_DATE", &ts)
        .env("GIT_COMMITTER_DATE", &ts)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn test_config() -> GitConfig {
    GitConfig {
        autocrlf: AutoCrlf::False,
        eol: Eol::Native,
        symlinks: true,
        ignorecase: false,
        name: None,
        email: None,
        editor: None,
        excludes_file: None,
        attributes_file: None,
        object_format: ObjectFormat::Sha1,
        ref_storage: RefStorage::Files,
        sparse_checkout: false,
        worktree: None,
        bare: false,
        filters: Default::default(),
        filter_required: Default::default(),
        non_deterministic_filters: Default::default(),
        lfs_storage: None,
        hooks_path: None,
    }
}

fn expected_upstream_via_git(root: &Path, local_ref: &str) -> Option<UpstreamStatus> {
    let up = String::from_utf8(git(
        root,
        &["for-each-ref", "--format=%(upstream)", "--", local_ref],
    ))
    .unwrap();
    let upstream_ref = up.lines().next().unwrap_or("").trim();
    if upstream_ref.is_empty() {
        return None;
    }
    let up_oid = real_git(root, &["rev-parse", "--verify", "--quiet", upstream_ref]);
    if !up_oid.status.success() {
        return None;
    }
    let local_oid = real_git(root, &["rev-parse", "--verify", "--quiet", local_ref]);
    if !local_oid.status.success() {
        return None;
    }
    let display = upstream_ref
        .strip_prefix("refs/remotes/")
        .or_else(|| upstream_ref.strip_prefix("refs/heads/"))
        .unwrap_or(upstream_ref)
        .as_bytes()
        .to_vec();
    let range = format!("{local_ref}...{upstream_ref}");
    let counts =
        String::from_utf8(git(root, &["rev-list", "--left-right", "--count", &range])).unwrap();
    let mut parts = counts.split_whitespace();
    let ahead = parts.next().unwrap().parse().unwrap();
    let behind = parts.next().unwrap().parse().unwrap();
    Some(UpstreamStatus {
        name: display,
        ahead,
        behind,
    })
}

fn rev_parse_id(root: &Path, rev: &str) -> GitId {
    let hex = String::from_utf8(git(root, &["rev-parse", rev])).unwrap();
    let bytes = hex::decode(hex.trim()).unwrap();
    GitId::new(ObjectFormat::Sha1, &bytes).unwrap()
}

#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

fn make_logging_git(work: &Path, log_path: &Path) -> (TestDir, EnvGuard, Git) {
    let real_git_path = find_on_path().unwrap();
    let bin_dir = TestDir::new_executable("upstream-spawn-log");
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
        shell_quote(log_path),
        shell_quote(&real_git_path),
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\necho %* >> \"{}\"\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(log_path),
        batch_path(&real_git_path),
    );
    let wrapper = fake_git(bin_dir.path(), "git-upstream-log", &unix, &windows);
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, work);
    env.set("ORD_GIT", &wrapper);
    let git_handle = Git::find(work).unwrap();
    fs::write(log_path, b"").unwrap();
    (bin_dir, env, git_handle)
}

fn init_repo_with_commit(dir: &Path, branch: &str, filename: &str, content: &str, ts: u64) {
    git(dir, &["init", "-q"]);
    git(
        dir,
        &["symbolic-ref", "HEAD", &format!("refs/heads/{branch}")],
    );
    fs::write(dir.join(filename), content).unwrap();
    git(dir, &["add", filename]);
    git_with_date(dir, &["commit", "-q", "-m", "init"], ts);
}

#[test]
fn config_parser_handles_standard_custom_local_slash_and_fallbacks() {
    let standard = b"[remote \"origin\"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n";
    assert_eq!(
        resolve_upstream_from_config(standard, b"main"),
        ConfigUpstream::Resolved(b"refs/remotes/origin/main".to_vec())
    );
    assert_eq!(
        resolve_upstream_from_config(standard, b"other"),
        ConfigUpstream::None
    );

    let custom_and_slash = b"[remote \"upstream\"]\n\tfetch = +refs/heads/*:refs/remotes/upstream/*\n[branch \"feature/sub/topic\"]\n\tremote = upstream\n\tmerge = feature/sub/topic\n";
    assert_eq!(
        resolve_upstream_from_config(custom_and_slash, b"feature/sub/topic"),
        ConfigUpstream::Resolved(b"refs/remotes/upstream/feature/sub/topic".to_vec())
    );

    let local_dot = b"[branch \"topic\"]\n\tremote = .\n\tmerge = refs/heads/main\n";
    assert_eq!(
        resolve_upstream_from_config(local_dot, b"topic"),
        ConfigUpstream::Resolved(b"refs/heads/main".to_vec())
    );

    let with_include = b"[include]\n\tpath = extra.conf\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n";
    assert_eq!(
        resolve_upstream_from_config(with_include, b"main"),
        ConfigUpstream::Fallback
    );

    let with_include_if = b"[includeIf \"gitdir:~/work/\"]\n\tpath = work.conf\n";
    assert_eq!(
        resolve_upstream_from_config(with_include_if, b"main"),
        ConfigUpstream::Fallback
    );

    let with_worktree_cfg = b"[extensions]\n\tworktreeConfig = true\n[remote \"origin\"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n";
    assert_eq!(
        resolve_upstream_from_config(with_worktree_cfg, b"main"),
        ConfigUpstream::Fallback
    );

    let ambiguous_merge = b"[remote \"origin\"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n\tmerge = refs/heads/other\n";
    assert_eq!(
        resolve_upstream_from_config(ambiguous_merge, b"main"),
        ConfigUpstream::Fallback
    );

    let negative_refspec = b"[remote \"origin\"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\tfetch = ^refs/heads/wip\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n";
    assert_eq!(
        resolve_upstream_from_config(negative_refspec, b"main"),
        ConfigUpstream::Fallback
    );
}

#[test]
fn upstream_resolution_matches_git_across_remotes_local_slash_and_worktree() {
    let dir = TestDir::new("upstream-resolution");
    let bare = dir.path().join("bare.git");
    let work = dir.path().join("work");
    let linked = dir.path().join("linked-wt");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&work).unwrap();

    let mut base_env = EnvGuard::new();
    isolate_git_env(&mut base_env, dir.path());

    git(&bare, &["init", "--bare", "-q"]);
    init_repo_with_commit(&work, "main", "a.txt", "one\n", 1_700_000_100);
    git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&work, &["push", "-q", "-u", "origin", "main"]);

    // 1. Default `origin` tracking -> zero git spawns.
    let log_path = dir.path().join("spawns.log");
    let (_bin, _env, git_handle) = make_logging_git(&work, &log_path);
    let cfg = test_config();
    let state = refs::read_state(git_handle.git_dir(), &cfg, &git_handle).unwrap();
    fs::write(&log_path, b"").unwrap();
    let observed = observe_upstream(&git_handle, &cfg, &state);
    assert_eq!(
        observed,
        expected_upstream_via_git(&work, "refs/heads/main")
    );
    assert_eq!(
        observed,
        Some(UpstreamStatus {
            name: b"origin/main".to_vec(),
            ahead: 0,
            behind: 0,
        })
    );
    assert!(
        fs::read_to_string(&log_path).unwrap().trim().is_empty(),
        "default origin synced upstream must spawn zero git processes"
    );

    // 2. Custom remote + slash-containing branch name -> zero git spawns.
    git(
        &work,
        &["remote", "add", "upstream", bare.to_str().unwrap()],
    );
    git(&work, &["checkout", "-q", "-b", "feature/deep/topic"]);
    fs::write(work.join("b.txt"), "two\n").unwrap();
    git(&work, &["add", "b.txt"]);
    git_with_date(
        &work,
        &["commit", "-q", "-m", "topic commit"],
        1_700_000_200,
    );
    git(
        &work,
        &["push", "-q", "-u", "upstream", "feature/deep/topic"],
    );

    let state = refs::read_state(git_handle.git_dir(), &cfg, &git_handle).unwrap();
    fs::write(&log_path, b"").unwrap();
    let observed = observe_upstream(&git_handle, &cfg, &state);
    assert_eq!(
        observed,
        expected_upstream_via_git(&work, "refs/heads/feature/deep/topic")
    );
    assert_eq!(
        observed,
        Some(UpstreamStatus {
            name: b"upstream/feature/deep/topic".to_vec(),
            ahead: 0,
            behind: 0,
        })
    );
    assert!(
        fs::read_to_string(&log_path).unwrap().trim().is_empty(),
        "custom remote slash branch must spawn zero git processes"
    );

    // 3. Local `.` upstream branch -> zero git spawns.
    git(
        &work,
        &["checkout", "-q", "-b", "local-track", "--track", "main"],
    );
    fs::write(work.join("c.txt"), "three\n").unwrap();
    git(&work, &["add", "c.txt"]);
    git_with_date(&work, &["commit", "-q", "-m", "local ahead"], 1_700_000_300);

    let state = refs::read_state(git_handle.git_dir(), &cfg, &git_handle).unwrap();
    fs::write(&log_path, b"").unwrap();
    let observed = observe_upstream(&git_handle, &cfg, &state);
    assert_eq!(
        observed,
        expected_upstream_via_git(&work, "refs/heads/local-track")
    );
    assert_eq!(
        observed,
        Some(UpstreamStatus {
            name: b"main".to_vec(),
            ahead: 1,
            behind: 0,
        })
    );
    assert!(
        fs::read_to_string(&log_path).unwrap().trim().is_empty(),
        "local `.` upstream must spawn zero git processes"
    );

    // 4. Linked worktree -> reads common_dir/config with zero git spawns.
    git(
        &work,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt/branch",
            linked.to_str().unwrap(),
            "origin/main",
        ],
    );
    let wt_log = dir.path().join("wt-spawns.log");
    let (_wt_bin, _wt_env, wt_git) = make_logging_git(&linked, &wt_log);
    let wt_state = refs::read_state(wt_git.git_dir(), &cfg, &wt_git).unwrap();
    fs::write(&wt_log, b"").unwrap();
    let observed = observe_upstream(&wt_git, &cfg, &wt_state);
    assert_eq!(
        observed,
        expected_upstream_via_git(&linked, "refs/heads/wt/branch")
    );
    assert!(
        fs::read_to_string(&wt_log).unwrap().trim().is_empty(),
        "linked worktree upstream must spawn zero git processes"
    );

    // 5. Detached HEAD and missing upstream ref -> None with zero git spawns.
    git(&work, &["checkout", "-q", "--detach", "HEAD"]);
    let detached_state = refs::read_state(git_handle.git_dir(), &cfg, &git_handle).unwrap();
    fs::write(&log_path, b"").unwrap();
    assert_eq!(observe_upstream(&git_handle, &cfg, &detached_state), None);
    assert!(fs::read_to_string(&log_path).unwrap().trim().is_empty());

    git(&work, &["checkout", "-q", "main"]);
    git(&work, &["update-ref", "-d", "refs/remotes/origin/main"]);
    let missing_up_state = refs::read_state(git_handle.git_dir(), &cfg, &git_handle).unwrap();
    fs::write(&log_path, b"").unwrap();
    assert_eq!(observe_upstream(&git_handle, &cfg, &missing_up_state), None);
    assert!(fs::read_to_string(&log_path).unwrap().trim().is_empty());
}

#[test]
fn upstream_resolution_falls_back_on_include_and_worktree_config() {
    let dir = TestDir::new("upstream-config-fallback");
    let bare = dir.path().join("bare.git");
    let work = dir.path().join("work");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&work).unwrap();

    let mut base_env = EnvGuard::new();
    isolate_git_env(&mut base_env, dir.path());

    git(&bare, &["init", "--bare", "-q"]);
    init_repo_with_commit(&work, "main", "a.txt", "one\n", 1_700_000_100);
    git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&work, &["push", "-q", "-u", "origin", "main"]);

    // Move branch tracking into an included file.
    let included = work.join(".git").join("extra.conf");
    fs::write(
        &included,
        "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n",
    )
    .unwrap();
    git(&work, &["config", "--unset", "branch.main.remote"]);
    git(&work, &["config", "--unset", "branch.main.merge"]);
    git(&work, &["config", "include.path", "extra.conf"]);

    let log_path = dir.path().join("include-spawns.log");
    let (_bin, _env, git_handle) = make_logging_git(&work, &log_path);
    let cfg = test_config();
    let state = refs::read_state(git_handle.git_dir(), &cfg, &git_handle).unwrap();
    fs::write(&log_path, b"").unwrap();
    let observed = observe_upstream(&git_handle, &cfg, &state);
    assert_eq!(
        observed,
        expected_upstream_via_git(&work, "refs/heads/main")
    );
    assert!(
        fs::read_to_string(&log_path)
            .unwrap()
            .contains("for-each-ref"),
        "[include] must fall back to git for-each-ref"
    );

    // extensions.worktreeConfig also falls back accurately.
    git(&work, &["config", "--unset", "include.path"]);
    git(&work, &["config", "core.repositoryformatversion", "1"]);
    git(&work, &["config", "extensions.worktreeConfig", "true"]);
    git(
        &work,
        &["config", "--worktree", "branch.main.remote", "origin"],
    );
    git(
        &work,
        &[
            "config",
            "--worktree",
            "branch.main.merge",
            "refs/heads/main",
        ],
    );
    let state = refs::read_state(git_handle.git_dir(), &cfg, &git_handle).unwrap();
    fs::write(&log_path, b"").unwrap();
    let observed = observe_upstream(&git_handle, &cfg, &state);
    assert_eq!(
        observed,
        expected_upstream_via_git(&work, "refs/heads/main")
    );
    assert!(
        fs::read_to_string(&log_path)
            .unwrap()
            .contains("for-each-ref"),
        "extensions.worktreeConfig must fall back to git for-each-ref"
    );
}

#[test]
fn ahead_behind_walk_matches_git_for_ahead_behind_diverged_and_merges() {
    let dir = TestDir::new("upstream-walk-dag");
    let work = dir.path().join("work");
    fs::create_dir_all(&work).unwrap();

    let mut base_env = EnvGuard::new();
    isolate_git_env(&mut base_env, dir.path());

    // Base commit M.
    init_repo_with_commit(&work, "base", "a.txt", "base\n", 1_700_000_100);
    let base_oid = rev_parse_id(&work, "HEAD");

    // Advance `upstream-branch` by 2 commits.
    git(&work, &["checkout", "-q", "-b", "upstream-branch"]);
    fs::write(work.join("u1.txt"), "u1\n").unwrap();
    git(&work, &["add", "u1.txt"]);
    git_with_date(&work, &["commit", "-q", "-m", "u1"], 1_700_000_200);
    let u1_oid = rev_parse_id(&work, "HEAD");

    fs::write(work.join("u2.txt"), "u2\n").unwrap();
    git(&work, &["add", "u2.txt"]);
    git_with_date(&work, &["commit", "-q", "-m", "u2"], 1_700_000_300);
    let u2_oid = rev_parse_id(&work, "HEAD");

    // Branch `local-branch` from `base`, add 3 commits, then merge `u1`.
    git(&work, &["checkout", "-q", "-b", "local-branch", "base"]);
    for i in 1..=3 {
        let name = format!("l{i}.txt");
        fs::write(work.join(&name), format!("l{i}\n")).unwrap();
        git(&work, &["add", &name]);
        git_with_date(
            &work,
            &["commit", "-q", "-m", &format!("l{i}")],
            1_700_000_300 + i * 10,
        );
    }
    let l3_oid = rev_parse_id(&work, "HEAD");

    // Merge u1 into local-branch to test merge-commit history.
    git_with_date(
        &work,
        &[
            "merge",
            "-q",
            "--no-ff",
            "-m",
            "merge u1",
            &hex::encode(u1_oid.bytes()),
        ],
        1_700_000_400,
    );
    let merge_oid = rev_parse_id(&work, "HEAD");

    let cfg = test_config();
    let git_handle = Git::find(&work).unwrap();

    let cases = [
        ("synced", &base_oid, &base_oid, (0, 0)),
        ("ahead", &l3_oid, &base_oid, (3, 0)),
        ("behind", &base_oid, &u2_oid, (0, 2)),
        ("diverged", &l3_oid, &u2_oid, (3, 2)),
        ("merge-diverged", &merge_oid, &u2_oid, (4, 1)),
        ("merge-ahead", &merge_oid, &u1_oid, (4, 0)),
    ];

    for (label, local, up, expected) in cases {
        let range = format!(
            "{}...{}",
            hex::encode(local.bytes()),
            hex::encode(up.bytes())
        );
        let git_out =
            String::from_utf8(git(&work, &["rev-list", "--left-right", "--count", &range]))
                .unwrap();
        let mut parts = git_out.split_whitespace();
        let git_counts: (u64, u64) = (
            parts.next().unwrap().parse().unwrap(),
            parts.next().unwrap().parse().unwrap(),
        );
        assert_eq!(git_counts, expected, "git baseline mismatch for {label}");

        let in_proc = count_ahead_behind_loose(&git_handle, &cfg, local, up, DEFAULT_WALK_BUDGET);
        assert_eq!(in_proc, Some(expected), "in-process mismatch for {label}");
    }
}

#[test]
fn ahead_behind_falls_back_on_packed_shallow_and_budget() {
    let dir = TestDir::new("upstream-walk-fallbacks");
    let bare = dir.path().join("bare.git");
    let work = dir.path().join("work");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&work).unwrap();

    let mut base_env = EnvGuard::new();
    isolate_git_env(&mut base_env, dir.path());

    git(&bare, &["init", "--bare", "-q"]);
    init_repo_with_commit(&work, "main", "f.txt", "0\n", 1_700_000_000);
    git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&work, &["push", "-q", "-u", "origin", "main"]);

    for i in 1..=5 {
        fs::write(work.join("f.txt"), format!("{i}\n")).unwrap();
        git(&work, &["add", "f.txt"]);
        git_with_date(
            &work,
            &["commit", "-q", "-m", &format!("c{i}")],
            1_700_000_000 + i * 10,
        );
    }

    let cfg = test_config();
    let local_oid = rev_parse_id(&work, "refs/heads/main");
    let up_oid = rev_parse_id(&work, "refs/remotes/origin/main");
    let git_handle = Git::find(&work).unwrap();

    // 1. Budget smaller than commit chain returns None (fallback), while full budget succeeds.
    assert_eq!(
        count_ahead_behind_loose(&git_handle, &cfg, &local_oid, &up_oid, 3),
        None
    );
    assert_eq!(
        count_ahead_behind_loose(&git_handle, &cfg, &local_oid, &up_oid, DEFAULT_WALK_BUDGET),
        Some((5, 0))
    );

    // 2. Shallow marker forces fallback, and observe_upstream still returns exact counts.
    let shallow_path = work.join(".git").join("shallow");
    fs::write(&shallow_path, format!("{}\n", hex::encode(up_oid.bytes()))).unwrap();
    assert_eq!(
        count_ahead_behind_loose(&git_handle, &cfg, &local_oid, &up_oid, DEFAULT_WALK_BUDGET),
        None
    );
    let log_path = dir.path().join("fallback-spawns.log");
    let (_bin, _env, logged_git) = make_logging_git(&work, &log_path);
    let state = refs::read_state(logged_git.git_dir(), &cfg, &logged_git).unwrap();
    fs::write(&log_path, b"").unwrap();
    assert_eq!(
        observe_upstream(&logged_git, &cfg, &state),
        Some(UpstreamStatus {
            name: b"origin/main".to_vec(),
            ahead: 5,
            behind: 0,
        })
    );
    assert!(
        fs::read_to_string(&log_path).unwrap().contains("rev-list"),
        "shallow repo must fall back to git rev-list"
    );
    fs::remove_file(&shallow_path).unwrap();

    // 3. Packed commits force fallback to git rev-list and return exact counts.
    git(&work, &["repack", "-a", "-d", "-q"]);
    assert_eq!(
        count_ahead_behind_loose(&logged_git, &cfg, &local_oid, &up_oid, DEFAULT_WALK_BUDGET),
        None
    );
    fs::write(&log_path, b"").unwrap();
    let observed = observe_upstream(&logged_git, &cfg, &state);
    assert_eq!(
        observed,
        expected_upstream_via_git(&work, "refs/heads/main")
    );
    assert!(
        fs::read_to_string(&log_path).unwrap().contains("rev-list"),
        "packed commits must fall back to git rev-list"
    );
}
