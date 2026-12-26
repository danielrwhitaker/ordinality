use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::binary::{Git, Unavailable};
use pqvcs_cli_git::git::MAX_GIT_CONFIG_BYTES;
use pqvcs_kernel::git::ObjectFormat;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_git::git::binary::test_support::{
    fake_git, isolate_git_env, real_git, EnvGuard, TestDir,
};
use pqvcs_cli_git::git::config::{
    check_repo_config_regular, effective_config, find_and_read, find_and_read_read_only,
    parse_bool, parse_cache, parse_config_output, parse_entry_autocrlf, read, read_cache,
    read_cache_valid, read_uncached, render_cache, write_cache, AutoCrlf, Cache, CandidateFile,
    ConfigEntry, Eol, FileKey, FoundGitConfig, GitConfig, RefStorage,
};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

#[cfg(not(windows))]
use pqvcs_cli_git::git::binary::test_support::shell_quote;

/// Initializes a scratch Git repository and a colocated Ordinality layout.
fn init_repos(root: &Path) -> Repo {
    fs::create_dir_all(root).unwrap();
    let init = real_git(root, &["init", "--quiet", "--template="]);
    assert!(init.status.success(), "{init:?}");
    Repo::init(root, HashAlgorithm::Sha384, Profile::Default).unwrap()
}

/// Removes Windows' verbatim canonical-path prefix for use in a batch file.
#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

/// A wrapper around the real Git binary. Once `marker` exists, every
/// invocation fails loudly, proving whether a later cache read ran Git.
fn cached_probe_git(dir: &Path, real: &Path, marker: &Path) -> PathBuf {
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nif [ -e {} ]; then\n    echo 'wrapper disabled' >&2\n    exit 42\nfi\nexec {} \"$@\"\n",
        shell_quote(marker),
        shell_quote(real)
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\nif exist \"{}\" (\r\n  echo wrapper disabled 1>&2\r\n  exit /b 42\r\n)\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(marker),
        batch_path(real)
    );
    fake_git(dir, "git-probe", &unix, &windows)
}

/// A fake Git that accepts `version`, refuses ownership discovery, and
/// writes `probe` if `config` is ever invoked.
fn ownership_refusing_git(dir: &Path, probe: &Path) -> PathBuf {
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do\n    if [ \"$arg\" = version ]; then\n        echo 'git version 2.40.0'\n        exit 0\n    fi\n    if [ \"$arg\" = rev-parse ]; then\n        echo 'fatal: unsafe repository' >&2\n        exit 128\n    fi\n    if [ \"$arg\" = config ]; then\n        echo reached > {}\n        exit 0\n    fi\ndone\nexit 0\n",
        shell_quote(probe)
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\n:scan\r\nif \"%~1\"==\"\" exit /b 0\r\nif \"%~1\"==\"version\" (\r\n  echo git version 2.40.0\r\n  exit /b 0\r\n)\r\nif \"%~1\"==\"rev-parse\" (\r\n  echo fatal: unsafe repository 1>&2\r\n  exit /b 128\r\n)\r\nif \"%~1\"==\"config\" (\r\n  echo reached>\"{}\"\r\n  exit /b 0\r\n)\r\nshift\r\ngoto scan\r\n",
        batch_path(probe)
    );
    fake_git(dir, "git", &unix, &windows)
}

fn config_output(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in entries {
        out.extend_from_slice(b"file:x\0");
        out.extend_from_slice(key);
        out.push(b'\n');
        out.extend_from_slice(value);
        out.push(0);
    }
    out
}

fn effective_from(entries: &[(&[u8], &[u8])]) -> Result<GitConfig, CliError> {
    effective_config(&parse_config_output(&config_output(entries)).unwrap())
}

fn sample_cache() -> Cache {
    Cache {
        version: (2, 40, 0),
        binary: FileKey {
            path: PathBuf::from("git"),
            size: 1,
            mtime_ns: 2,
        },
        files: Vec::new(),
        candidates: Vec::new(),
        home: None,
        xdg_config_home: None,
        git_config_nosystem: None,
        userprofile: None,
        ord_git: None,
        path: None,
        pathext: None,
        msystem: None,
        config: GitConfig {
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
            filters: BTreeMap::new(),
            filter_required: std::collections::BTreeSet::new(),
            non_deterministic_filters: std::collections::BTreeSet::new(),
            lfs_storage: None,
            hooks_path: None,
            has_branch_upstream: false,
        },
    }
}

#[test]
fn git_boolean_and_enum_spellings_follow_git_syntax() {
    for (spelling, want) in [
        (&b"true"[..], true),
        (b"YES", true),
        (b"On", true),
        (b"1", true),
        (b"-1", true),
        (b"false", false),
        (b"no", false),
        (b"OFF", false),
        (b"0", false),
        (b"", false),
    ] {
        assert_eq!(parse_bool(spelling).unwrap(), want, "{spelling:?}");
    }
    for spelling in [b"maybe".as_slice(), b"2x"] {
        assert!(
            matches!(
                parse_bool(spelling),
                Err(CliError::GitData("invalid Git boolean setting"))
            ),
            "{spelling:?}"
        );
    }

    let input = ConfigEntry {
        origin: b"file:x".to_vec(),
        key: b"core.autocrlf".to_vec(),
        value: b"INPUT".to_vec(),
        has_value: true,
    };
    assert!(matches!(
        parse_entry_autocrlf(&input).unwrap(),
        AutoCrlf::Input
    ));
}

#[test]
fn git_config_enums_invalid_values_and_precedence_are_checked() {
    let cfg = effective_from(&[
        (b"extensions.objectFormat", b"sha256"),
        (b"extensions.refStorage", b"reftable"),
    ])
    .unwrap();
    assert_eq!(cfg.object_format, ObjectFormat::Sha256);
    assert!(matches!(cfg.ref_storage, RefStorage::Reftable));

    for (key, value, error) in [
        (&b"core.eol"[..], &b"foo"[..], "invalid core.eol"),
        (
            b"extensions.objectformat",
            b"md5",
            "invalid extensions.objectFormat",
        ),
        (
            b"extensions.refstorage",
            b"x",
            "invalid extensions.refStorage",
        ),
        (b"core.bare", b"maybe", "invalid Git boolean setting"),
    ] {
        let result = effective_from(&[(key, value)]);
        assert!(
            matches!(result, Err(CliError::GitData(message)) if message == error),
            "{key:?}={value:?}: {result:?}"
        );
    }

    let cfg = effective_from(&[(b"core.autocrlf", b"true"), (b"core.autocrlf", b"false")]).unwrap();
    assert!(matches!(cfg.autocrlf, AutoCrlf::False));
    let cfg =
        effective_from(&[(b"core.autocrlf", b"false"), (b"core.autocrlf", b"input")]).unwrap();
    assert!(matches!(cfg.autocrlf, AutoCrlf::Input));

    let mixed_key = effective_from(&[(b"Core.AutoCRLF", b"yes")]).unwrap();
    assert!(matches!(mixed_key.autocrlf, AutoCrlf::True));
}

#[test]
fn malformed_z_config_output_is_rejected() {
    for output in [
        b"file:x\0core.bare\ntrue".as_slice(),
        b"file:x\0\nvalue\0",
        b"file:x",
    ] {
        assert!(
            matches!(
                parse_config_output(output),
                Err(CliError::GitData("malformed git config output"))
            ),
            "{output:?}"
        );
    }
}

#[test]
fn malformed_config_cache_text_is_rejected_as_a_whole() {
    let rendered = render_cache(&sample_cache());
    assert!(parse_cache(rendered.as_bytes()).is_some());

    let truncated = &rendered[..rendered.len() - 1];
    assert!(parse_cache(truncated.as_bytes()).is_none());
    let duplicate = format!("{rendered}bare = false\n");
    assert!(parse_cache(duplicate.as_bytes()).is_none());
    let unknown = format!("{rendered}surprise = 1\n");
    assert!(parse_cache(unknown.as_bytes()).is_none());
    let missing = rendered.replacen("bare = false\n", "", 1);
    assert!(parse_cache(missing.as_bytes()).is_none());
    let broken_escape = rendered.replacen("home = none", "home = some \\xzz", 1);
    assert_ne!(broken_escape, rendered);
    assert!(parse_cache(broken_escape.as_bytes()).is_none());
    let mut not_utf8 = rendered.as_bytes().to_vec();
    not_utf8.push(0xff);
    assert!(parse_cache(&not_utf8).is_none());
}

#[test]
fn boolean_keys_distinguish_missing_and_explicit_empty_values() {
    let missing = effective_config(
        &parse_config_output(b"file:x\0core.bare\0file:x\0core.autocrlf\0").unwrap(),
    )
    .unwrap();
    assert!(missing.bare);
    assert!(matches!(missing.autocrlf, AutoCrlf::True));

    let empty = effective_config(
        &parse_config_output(b"file:x\0core.bare\n\0file:x\0core.autocrlf\n\0").unwrap(),
    )
    .unwrap();
    assert!(!empty.bare);
    assert!(matches!(empty.autocrlf, AutoCrlf::False));

    let empty_path =
        effective_config(&parse_config_output(b"file:x\0core.excludesfile\n\0").unwrap()).unwrap();
    assert_eq!(empty_path.excludes_file, None);
}

#[test]
fn cache_is_reused_without_git_and_refreshed_for_config_or_binary_change() {
    let dir = TestDir::new("config-cache");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let real = Git::find(&root).unwrap().exe().to_path_buf();
    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let marker = dir.path().join("git-disabled");
    let wrapped = cached_probe_git(&bin_dir, &real, &marker);
    env.set("ORD_GIT", &wrapped);
    let git = Git::find(&root).unwrap();

    let first = read(&git, &repo).unwrap();
    let cache = repo.dir().join("git").join("config-cache");
    assert!(cache.exists());
    fs::write(&marker, b"disabled").unwrap();

    let second = read(&git, &repo).unwrap();
    assert_eq!(format!("{first:?}"), format!("{second:?}"));
    assert!(read_cache_valid(&repo).unwrap().is_some());

    env.set("ORD_GIT", &real);
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "a different selected Git installation must not reuse the cache"
    );
    env.set("ORD_GIT", dir.path().join("missing-git"));
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "changing ORD_GIT to a missing binary must invalidate config-cache"
    );
    env.set("ORD_GIT", &wrapped);
    assert!(read_cache_valid(&repo).unwrap().is_some());

    let config_path = root.join(".git").join("config");
    let mut changed = fs::read(&config_path).unwrap();
    changed.extend_from_slice(b"\n; changed\n");
    fs::write(&config_path, changed).unwrap();
    let stale_after_config = read(&git, &repo);
    assert!(
        matches!(stale_after_config, Err(CliError::Git { .. })),
        "config change should force a fresh, now-failing Git invocation: {stale_after_config:?}"
    );

    fs::remove_file(&marker).unwrap();
    read(&git, &repo).unwrap();

    fs::write(&marker, b"disabled").unwrap();
    let mut binary = fs::OpenOptions::new().append(true).open(&wrapped).unwrap();
    use std::io::Write;
    binary.write_all(b"\n# changed\n").unwrap();
    drop(binary);
    let stale_after_binary = read(&git, &repo);
    assert!(
        matches!(stale_after_binary, Err(CliError::Git { .. })),
        "binary change should force a fresh, now-failing Git invocation: {stale_after_binary:?}"
    );
}

#[test]
fn find_reuses_cached_version_without_starting_git() {
    let dir = TestDir::new("version-cache");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let real = Git::find(&root).unwrap().exe().to_path_buf();
    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let marker = dir.path().join("git-disabled");
    let wrapped = cached_probe_git(&bin_dir, &real, &marker);
    env.set("ORD_GIT", &wrapped);
    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    fs::write(&marker, b"disabled").unwrap();
    let cached = Git::find(&root).unwrap();
    assert_eq!(cached.version(), git.version());
    read(&cached, &repo).unwrap();
}

#[test]
fn appearing_global_gitconfig_invalidates_cache() {
    let dir = TestDir::new("config-appears");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();

    let first = read(&git, &repo).unwrap();
    assert_eq!(first.name, None);
    assert!(repo.dir().join("git").join("config-cache").exists());

    fs::write(
        dir.path().join(".gitconfig"),
        b"[user]\n\tname = Cache Appeared\n",
    )
    .unwrap();
    let second = read(&git, &repo).unwrap();
    assert_eq!(second.name, Some(b"Cache Appeared".to_vec()));
}

#[test]
fn home_change_moves_excludes_file_in_cache() {
    let dir = TestDir::new("config-home-move");
    let root = dir.path().join("repo");
    let home1 = dir.path().join("home1");
    let home2 = dir.path().join("home2");
    fs::create_dir_all(&home1).unwrap();
    fs::create_dir_all(&home2).unwrap();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &home1);
    env.remove("ORD_GIT");
    env.remove("XDG_CONFIG_HOME");

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();

    let first = read(&git, &repo).unwrap();
    assert_eq!(
        first.excludes_file,
        Some(home1.join(".config").join("git").join("ignore"))
    );

    env.set("HOME", &home2);
    let second = read(&git, &repo).unwrap();
    assert_eq!(
        second.excludes_file,
        Some(home2.join(".config").join("git").join("ignore"))
    );
}

#[test]
fn ownership_refusal_stops_before_config_read() {
    let dir = TestDir::new("ownership-refusal");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    let repo = init_repos(&root);
    let probe = dir.path().join("config-invoked");
    let fake = ownership_refusing_git(dir.path(), &probe);
    env.set("ORD_GIT", &fake);
    let git = Git::find(&root).unwrap();

    let result = read(&git, &repo);
    match result {
        Err(CliError::Git {
            command, stderr, ..
        }) => {
            assert_eq!(command, "rev-parse");
            assert!(
                stderr.contains("unsafe repository"),
                "stderr did not preserve the discovery failure"
            );
        }
        other => panic!("expected ownership discovery failure, got {other:?}"),
    }
    assert!(!probe.exists(), "git config ran despite ownership refusal");
}

#[test]
fn check_repo_config_regular_rejects_oversized_and_non_regular_files() {
    let dir = TestDir::new("config-bounded");
    let git_dir = dir.path().join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    let cfg = git_dir.join("config");

    check_repo_config_regular(&git_dir, false).unwrap();
    assert!(matches!(
        check_repo_config_regular(&git_dir, true),
        Err(CliError::GitData(".git/config is missing"))
    ));

    File::create(&cfg)
        .unwrap()
        .set_len(MAX_GIT_CONFIG_BYTES + 1)
        .unwrap();
    assert!(matches!(
        check_repo_config_regular(&git_dir, false),
        Err(CliError::GitData(_))
    ));
    fs::remove_file(&cfg).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        pqvcs_cli_git::mkfifo_for_test(&cfg, "0600");
        assert!(matches!(
            check_repo_config_regular(&git_dir, false),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&cfg).unwrap();

        symlink("/dev/null", &cfg).unwrap();
        assert!(matches!(
            check_repo_config_regular(&git_dir, false),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&cfg).unwrap();

        // Symlinked .git directory is rejected before inspecting .git/config.
        let foreign = dir.path().join("foreign-git");
        fs::create_dir_all(&foreign).unwrap();
        fs::write(foreign.join("config"), b"[core]\n").unwrap();
        let linked_git = dir.path().join("linked-dot-git");
        symlink(&foreign, &linked_git).unwrap();
        assert!(matches!(
            check_repo_config_regular(&linked_git, true),
            Err(CliError::NotColocatable(_))
        ));
    }
}

#[test]
fn find_and_read_reuses_cache_without_git_and_refreshes_on_change() {
    let dir = TestDir::new("find-and-read-cache");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let real = Git::find(&root).unwrap().exe().to_path_buf();
    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let marker = dir.path().join("git-disabled");
    let wrapped = cached_probe_git(&bin_dir, &real, &marker);
    env.set("ORD_GIT", &wrapped);

    let FoundGitConfig::Ready(first_git, first_cfg) = find_and_read(&repo).unwrap() else {
        panic!("expected Git to be ready");
    };
    assert!(repo.dir().join("git").join("config-cache").exists());

    // Disable the wrapped binary; find_and_read must succeed from config-cache
    // without invoking Git at all.
    fs::write(&marker, b"disabled").unwrap();
    let FoundGitConfig::Ready(second_git, second_cfg) = find_and_read(&repo).unwrap() else {
        panic!("expected cached Git to be ready");
    };
    assert_eq!(second_git.version(), first_git.version());
    assert_eq!(format!("{first_cfg:?}"), format!("{second_cfg:?}"));

    // Mutating .git/config invalidates the cache and forces a fresh Git call.
    let config_path = root.join(".git").join("config");
    let mut changed = fs::read(&config_path).unwrap();
    changed.extend_from_slice(b"\n; changed\n");
    fs::write(&config_path, changed).unwrap();
    assert!(matches!(find_and_read(&repo), Err(CliError::Git { .. })));

    // Unavailable Git is reported via FoundGitConfig::Unavailable.
    env.set("ORD_GIT", dir.path().join("missing-git"));
    assert!(matches!(
        find_and_read(&repo).unwrap(),
        FoundGitConfig::Unavailable(Unavailable("git not found"))
    ));
}

#[test]
fn filter_commands_are_parsed_with_case_preserved_and_cached() {
    let cfg = effective_from(&[
        (b"filter.MyFilter.clean", b"sh tools/clean.sh --mode=1"),
        (b"filter.MyFilter.smudge", b"sh tools/smudge.sh"),
        (b"filter.MyFilter.process", b"git-lfs filter-process"),
        (b"filter.disabled.clean", b"tr a-z A-Z"),
        (b"filter.disabled.clean", b""),
        (b"filter.MyFilter.required", b"true"),
        (b"filter.has space.clean", b"cat"),
    ])
    .unwrap();
    assert_eq!(
        cfg.filters.get(b"filter.MyFilter.clean".as_slice()),
        Some(&b"sh tools/clean.sh --mode=1".to_vec())
    );
    assert_eq!(
        cfg.filters.get(b"filter.MyFilter.smudge".as_slice()),
        Some(&b"sh tools/smudge.sh".to_vec())
    );
    assert_eq!(
        cfg.filters.get(b"filter.MyFilter.process".as_slice()),
        Some(&b"git-lfs filter-process".to_vec())
    );
    assert_eq!(
        cfg.filters.get(b"filter.has space.clean".as_slice()),
        Some(&b"cat".to_vec())
    );
    assert!(!cfg
        .filters
        .contains_key(b"filter.disabled.clean".as_slice()));
    assert!(!cfg
        .filters
        .contains_key(b"filter.MyFilter.required".as_slice()));

    let mut cache = sample_cache();
    cache.config.filters = cfg.filters.clone();
    let rendered = render_cache(&cache);
    let parsed = parse_cache(rendered.as_bytes()).expect("cache with filters should parse");
    assert_eq!(parsed.config.filters, cfg.filters);
}

#[test]
fn config_read_and_cache_reject_bare_and_worktree_layouts() {
    let dir = TestDir::new("config-unsupported-layouts");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    // Seed a valid config cache first.
    read(&git, &repo).unwrap();
    let cache_path = repo.dir().join("git").join("config-cache");
    let valid_cache = fs::read_to_string(&cache_path).unwrap();

    // Tampering the cached config to bare = true fails on both read_cache_valid and read.
    let bare_cache = valid_cache.replacen("bare = false\n", "bare = true\n", 1);
    assert_ne!(bare_cache, valid_cache);
    fs::write(&cache_path, &bare_cache).unwrap();
    assert!(matches!(
        read_cache_valid(&repo),
        Err(CliError::NotColocatable(_))
    ));
    assert!(matches!(
        read(&git, &repo),
        Err(CliError::NotColocatable(_))
    ));
    assert!(matches!(
        find_and_read(&repo),
        Err(CliError::NotColocatable(_))
    ));

    // Tampering the cached config to set worktree fails on both read_cache_valid and read.
    let wt_cache = valid_cache.replacen("worktree = none\n", "worktree = some /tmp/wt\n", 1);
    assert_ne!(wt_cache, valid_cache);
    fs::write(&cache_path, &wt_cache).unwrap();
    assert!(matches!(
        read_cache_valid(&repo),
        Err(CliError::NotColocatable(_))
    ));
    assert!(matches!(
        read(&git, &repo),
        Err(CliError::NotColocatable(_))
    ));
    assert!(matches!(
        find_and_read(&repo),
        Err(CliError::NotColocatable(_))
    ));

    // Restore valid cache, then set core.bare = true in .git/config -> cache miss + refusal.
    fs::write(&cache_path, &valid_cache).unwrap();
    let set_bare = real_git(&root, &["config", "core.bare", "true"]);
    assert!(set_bare.status.success(), "{set_bare:?}");
    assert!(matches!(
        read(&git, &repo),
        Err(CliError::NotColocatable(_))
    ));
    assert!(matches!(
        read_uncached(&git),
        Err(CliError::NotColocatable(_))
    ));

    // Unset core.bare and set core.worktree -> refusal on both read and read_uncached.
    let unset_bare = real_git(&root, &["config", "core.bare", "false"]);
    assert!(unset_bare.status.success(), "{unset_bare:?}");
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    let set_wt = real_git(
        &root,
        &["config", "core.worktree", elsewhere.to_str().unwrap()],
    );
    assert!(set_wt.status.success(), "{set_wt:?}");
    assert!(matches!(
        read(&git, &repo),
        Err(CliError::NotColocatable(_))
    ));
    assert!(matches!(
        read_uncached(&git),
        Err(CliError::NotColocatable(_))
    ));
}

#[test]
fn cache_round_trips_non_ascii_identities_and_paths_in_printable_ascii() {
    let mut cache = sample_cache();
    cache.config.name = Some("René 日本語".as_bytes().to_vec());
    cache.config.email = Some("rené@example.test".as_bytes().to_vec());
    cache.config.excludes_file = Some(PathBuf::from("/tmp/café/ignore"));
    cache.config.attributes_file = Some(PathBuf::from("/tmp/日本語/attributes"));
    cache.home = Some(b"/tmp/caf\xc3\xa9/home".to_vec());
    cache.files.push(FileKey {
        path: PathBuf::from("/tmp/café/.gitconfig"),
        size: 42,
        mtime_ns: 123_456,
    });
    cache.candidates.push(CandidateFile {
        path: PathBuf::from("/tmp/café/missing"),
        key: None,
    });
    cache.config.filters.insert(
        b"filter.caf\xc3\xa9.clean".to_vec(),
        b"clean-cmd --name caf\xc3\xa9".to_vec(),
    );

    let rendered = render_cache(&cache);
    assert!(
        rendered
            .bytes()
            .all(|b| b == b'\n' || (0x20..=0x7e).contains(&b)),
        "cache text must stay printable ASCII: {rendered}"
    );
    assert!(rendered.contains("\\xc3\\xa9"), "{rendered}");

    let parsed = parse_cache(rendered.as_bytes()).expect("valid cache");
    assert_eq!(parsed.config.name, cache.config.name);
    assert_eq!(parsed.config.email, cache.config.email);
    assert_eq!(parsed.config.editor, cache.config.editor);
    assert_eq!(parsed.config.excludes_file, cache.config.excludes_file);
    assert_eq!(parsed.config.attributes_file, cache.config.attributes_file);
    assert_eq!(parsed.home, cache.home);
    assert_eq!(parsed.files.len(), 1);
    assert_eq!(parsed.files[0].path, cache.files[0].path);
    assert_eq!(parsed.candidates.len(), 1);
    assert_eq!(parsed.candidates[0].path, cache.candidates[0].path);
    assert_eq!(parsed.config.filters, cache.config.filters);
}

#[test]
fn git_config_parses_core_editor_and_round_trips_through_cache() {
    let cfg = effective_from(&[(b"core.editor", b"code --wait")]).unwrap();
    assert_eq!(cfg.editor.as_deref(), Some(b"code --wait".as_slice()));

    // Later entry wins; empty value clears it.
    let overridden =
        effective_from(&[(b"core.editor", b"vim"), (b"Core.Editor", b"nano -w")]).unwrap();
    assert_eq!(overridden.editor.as_deref(), Some(b"nano -w".as_slice()));

    let cleared = effective_from(&[(b"core.editor", b"vim"), (b"core.editor", b"")]).unwrap();
    assert_eq!(cleared.editor, None);

    let mut cache = sample_cache();
    cache.config.editor = Some(b"\"my editor\" --wait".to_vec());
    let rendered = render_cache(&cache);
    let parsed = parse_cache(rendered.as_bytes()).expect("valid cache");
    assert_eq!(parsed.config.editor, cache.config.editor);
}

#[test]
fn find_and_read_read_only_reads_core_editor_without_writing_config_cache() {
    let dir = TestDir::new("git-config-ro-editor");
    let root = dir.path().join("repo");
    let repo = init_repos(&root);
    let set = real_git(&root, &["config", "core.editor", "nano --nowrap"]);
    assert!(set.status.success(), "{set:?}");

    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    let cache_path = repo.dir().join("git").join("config-cache");
    assert!(!cache_path.exists());

    let found = find_and_read_read_only(&repo).unwrap();
    let FoundGitConfig::Ready(_, cfg) = found else {
        panic!("expected Ready git config, got {found:?}");
    };
    assert_eq!(cfg.editor.as_deref(), Some(b"nano --nowrap".as_slice()));
    assert!(
        !cache_path.exists(),
        "find_and_read_read_only must not create config-cache"
    );
}

#[test]
fn executable_selection_env_changes_invalidate_config_cache() {
    let dir = TestDir::new("config-cache-env-invalidation");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");
    env.set("PATHEXT", ".EXE;.CMD");
    env.set("MSYSTEM", "UCRT64");

    let repo = init_repos(&root);
    let real = Git::find(&root).unwrap().exe().to_path_buf();
    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let marker = dir.path().join("git-disabled");
    let wrapped = cached_probe_git(&bin_dir, &real, &marker);
    env.set("ORD_GIT", &wrapped);
    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    // Disable the wrapper so any warm cache hit proves Git was not spawned.
    fs::write(&marker, b"disabled").unwrap();
    let (cached_git, _) = read_cache_valid(&repo)
        .unwrap()
        .expect("warm config-cache should hit with matching executable env");
    assert_eq!(cached_git.version(), git.version());

    // Changing each executable-selection variable must invalidate the cache.
    env.set("ORD_GIT", &real);
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "changing ORD_GIT must invalidate config-cache"
    );
    env.set("ORD_GIT", &wrapped);
    assert!(read_cache_valid(&repo).unwrap().is_some());

    let orig_path = pqvcs_cli_core::env::var_os("PATH");
    env.set("PATH", dir.path().join("other-path"));
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "changing PATH must invalidate config-cache"
    );
    if let Some(orig) = orig_path {
        env.set("PATH", orig);
    } else {
        env.remove("PATH");
    }
    assert!(read_cache_valid(&repo).unwrap().is_some());

    env.set("PATHEXT", ".COM;.EXE");
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "changing PATHEXT must invalidate config-cache"
    );
    env.set("PATHEXT", ".EXE;.CMD");
    assert!(read_cache_valid(&repo).unwrap().is_some());

    env.set("MSYSTEM", "MINGW64");
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "changing MSYSTEM must invalidate config-cache"
    );
    // Changing MSYSTEM also forces find_and_read to trigger fresh selection/probing
    // (which hits the disabled wrapper and errors instead of reusing the stale cache).
    let refreshed = find_and_read(&repo);
    assert!(
        matches!(refreshed, Err(CliError::Git { .. })),
        "MSYSTEM change must bypass stale cache and re-probe Git: {refreshed:?}"
    );
    env.set("MSYSTEM", "UCRT64");
    assert!(read_cache_valid(&repo).unwrap().is_some());
}

#[test]
fn branch_upstream_presence_is_parsed_and_cached() {
    let without = effective_from(&[(b"core.bare", b"false")]).unwrap();
    assert!(!without.has_branch_upstream);

    let with = effective_from(&[
        (b"branch.main.remote", b"origin"),
        (b"branch.main.merge", b"refs/heads/main"),
    ])
    .unwrap();
    assert!(with.has_branch_upstream);

    let mut cache = sample_cache();
    cache.config.has_branch_upstream = true;
    let rendered = render_cache(&cache);
    let parsed = parse_cache(rendered.as_bytes()).expect("valid format-7 cache");
    assert!(parsed.config.has_branch_upstream);
}

mod cache_write_tests;
