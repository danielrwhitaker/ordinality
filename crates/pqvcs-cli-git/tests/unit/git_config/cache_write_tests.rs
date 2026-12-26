use super::*;

#[test]
fn config_candidates_deduplicates_paths_present_in_config_files() {
    let dir = TestDir::new("config-candidates-dedup");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let gitconfig = dir.path().join(".gitconfig");
    fs::write(&gitconfig, b"[user]\n\tname = Dedup Tester\n").unwrap();

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    let cache_path = repo.dir().join("git").join("config-cache");
    let cache = read_cache(&cache_path).expect("config-cache should be written and parseable");
    assert!(
        cache.files.iter().any(|f| f.path == gitconfig),
        "~/.gitconfig should be recorded in config files: {:?}",
        cache.files
    );
    assert!(
        !cache.candidates.iter().any(|c| c.path == gitconfig),
        "~/.gitconfig already in config_files must not be duplicated in candidates: {:?}",
        cache.candidates
    );
}

#[test]
#[allow(clippy::disallowed_methods)]
fn write_cache_retries_transient_busy_errors_and_cleans_up_temp_on_failure() {
    use std::cell::Cell;
    use std::io;
    use std::rc::Rc;

    use pqvcs_cli_git::git::atomic_write::TestRenameHookGuard;

    let dir = TestDir::new("config-cache-busy");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    let cache_path = repo.dir().join("git").join("config-cache");
    let cache = read_cache(&cache_path).expect("initial cache");
    let initial_bytes = fs::read(&cache_path).unwrap();

    // Transient busy errors are retried and atomically replace config-cache.
    let attempts = Rc::new(Cell::new(0usize));
    let attempts_hook = Rc::clone(&attempts);
    let guard = TestRenameHookGuard::install(move |from, to| {
        let n = attempts_hook.get() + 1;
        attempts_hook.set(n);
        if n <= 2 {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        } else {
            fs::rename(from, to)
        }
    });
    write_cache(&cache_path, &cache).unwrap();
    drop(guard);
    assert_eq!(attempts.get(), 3);
    assert_eq!(fs::read(&cache_path).unwrap(), initial_bytes);

    // Persistent busy error preserves existing config-cache and removes temp files.
    let guard =
        TestRenameHookGuard::install(|_, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)));
    assert!(write_cache(&cache_path, &cache).is_err());
    drop(guard);
    assert_eq!(fs::read(&cache_path).unwrap(), initial_bytes);
    let leftover: Vec<_> = fs::read_dir(cache_path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(leftover.is_empty(), "leftover temp files: {leftover:?}");
}

#[test]
fn write_cache_performs_no_file_sync_or_dir_flush() {
    use pqvcs_cli_git::git::atomic_write::file_sync_log;

    let dir = TestDir::new("config-cache-no-sync");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    let cache_path = repo.dir().join("git").join("config-cache");

    file_sync_log::take();
    pqvcs_cli_core::repo::dir_flush_log::take();
    read(&git, &repo).unwrap();
    assert!(cache_path.exists());
    assert!(file_sync_log::take().is_empty());
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());

    let cache = read_cache(&cache_path).expect("written config-cache");
    write_cache(&cache_path, &cache).unwrap();
    assert!(file_sync_log::take().is_empty());
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());
}

#[test]
fn config_cache_rejects_empty_zero_filled_legacy_and_tail_truncated_inputs() {
    let mut cache = sample_cache();
    cache.files.push(FileKey {
        path: PathBuf::from("/tmp/repo/.git/config"),
        size: 100,
        mtime_ns: 12345,
    });
    cache.candidates.push(CandidateFile {
        path: PathBuf::from("/tmp/example/.gitconfig"),
        key: None,
    });
    let rendered = render_cache(&cache);
    assert!(rendered.starts_with("format = 7\n") && rendered.ends_with("end = 1\n"));
    assert!(parse_cache(rendered.as_bytes()).is_some());

    // Empty, zero-filled, and legacy format-4/format-5/format-6 inputs are rejected.
    assert!(parse_cache(b"").is_none());
    assert!(parse_cache(&vec![0u8; rendered.len()]).is_none());
    assert!(parse_cache(b"\0\0\0\n").is_none());
    let legacy_v4 = rendered
        .replacen("format = 7\n", "format = 4\n", 1)
        .replacen("end = 1\n", "", 1);
    assert!(parse_cache(legacy_v4.as_bytes()).is_none());
    let legacy_v5 = rendered.replacen("format = 7\n", "format = 5\n", 1);
    assert!(parse_cache(legacy_v5.as_bytes()).is_none());
    let legacy_v6 = rendered
        .replacen("format = 7\n", "format = 6\n", 1)
        .replacen("has_branch_upstream = false\n", "", 1);
    assert!(parse_cache(legacy_v6.as_bytes()).is_none());

    // Tail truncation right after msystem, file, or candidate is rejected.
    for marker in ["msystem = none\n", "file = ", "candidate = "] {
        let pos = rendered.find(marker).expect("marker present");
        let nl = rendered.get(pos..).and_then(|s| s.find('\n')).unwrap();
        let cut = pos.saturating_add(nl).saturating_add(1);
        assert!(parse_cache(rendered.get(..cut).unwrap().as_bytes()).is_none());
    }

    // End-to-end: read_with_discovery falls back to read_fresh on empty, zero-filled,
    // and tail-truncated config-cache files and rewrites a valid format-5 cache.
    let dir = TestDir::new("config-cache-power-loss");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");
    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    let expected = read(&git, &repo).unwrap();
    let cache_path = repo.dir().join("git").join("config-cache");
    let good = fs::read_to_string(&cache_path).unwrap();
    let pos = good.find("msystem = ").expect("msystem line");
    let nl = good.get(pos..).and_then(|s| s.find('\n')).unwrap();
    let cut = pos.saturating_add(nl).saturating_add(1);
    let tail_truncated = good.get(..cut).unwrap().as_bytes().to_vec();

    for corrupt in [Vec::new(), vec![0u8; good.len()], tail_truncated] {
        fs::write(&cache_path, &corrupt).unwrap();
        assert!(read_cache(&cache_path).is_none());
        let recovered = read(&git, &repo).unwrap();
        assert_eq!(format!("{recovered:?}"), format!("{expected:?}"));
        assert!(read_cache(&cache_path).is_some());
    }
}
