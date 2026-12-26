use std::fs::{self};
use std::time::{Duration, Instant};

use std::path::PathBuf;

use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::lock::{
    next_backoff_sleep, read_lock_info, resolve_lock_wait, write_lock_info, LockHolderInfo,
    LOCK_BACKOFF_INITIAL_MS, LOCK_INFO_FILE, LOCK_WAIT,
};
use pqvcs_cli_core::repo::{LockMode, Repo, LOCK_WAIT_ENV};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = pqvcs_cli_core::test_tmp::temp_root()
            .join(format!("pqvcs-lock-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn next_backoff_sleep_doubles_with_bounded_jitter_and_clamps_to_remaining() {
    let mut base = LOCK_BACKOFF_INITIAL_MS;
    let expected_caps = [5u64, 10, 20, 40, 80, 100, 100];
    for expected_cap in expected_caps {
        assert_eq!(base, expected_cap);
        let half = expected_cap / 2;
        let (min_sleep, next_a) = next_backoff_sleep(base, 0, Duration::from_secs(10));
        let (max_sleep, next_b) = next_backoff_sleep(base, u64::MAX, Duration::from_secs(10));
        assert_eq!(next_a, next_b);
        assert!(
            min_sleep >= Duration::from_millis(half.max(1)),
            "{min_sleep:?}"
        );
        assert!(
            max_sleep <= Duration::from_millis(expected_cap),
            "{max_sleep:?}"
        );
        // Verify jitter spans the range across distinct random inputs.
        for r in 0..16u64 {
            let (s, _) = next_backoff_sleep(base, r, Duration::from_secs(10));
            assert!(
                s >= Duration::from_millis(half.max(1)) && s <= Duration::from_millis(expected_cap),
                "base={base} r={r} sleep={s:?}"
            );
        }
        base = next_a;
    }

    // Clamp to remaining budget.
    let (clamped, _) = next_backoff_sleep(100, 99, Duration::from_millis(7));
    assert_eq!(clamped, Duration::from_millis(7));
    let (zero, _) = next_backoff_sleep(100, 99, Duration::ZERO);
    assert_eq!(zero, Duration::ZERO);
}

#[test]
fn resolve_lock_wait_follows_cli_env_config_default_precedence() {
    assert_eq!(
        resolve_lock_wait(Some(Duration::from_millis(12)), Some("34"), Some(56)),
        Duration::from_millis(12)
    );
    assert_eq!(
        resolve_lock_wait(None, Some("34"), Some(56)),
        Duration::from_millis(34)
    );
    assert_eq!(
        resolve_lock_wait(None, Some("not-a-number"), Some(56)),
        Duration::from_millis(56)
    );
    assert_eq!(
        resolve_lock_wait(None, None, Some(56)),
        Duration::from_millis(56)
    );
    assert_eq!(resolve_lock_wait(None, None, None), LOCK_WAIT);
}

#[test]
fn lock_info_fallback_on_missing_malformed_oversized_and_symlink() {
    let dir = TempDir::new();
    let info_path = dir.0.join(LOCK_INFO_FILE);

    // Missing file
    assert_eq!(read_lock_info(&info_path), LockHolderInfo::default());

    // Malformed content
    fs::write(&info_path, b"not-valid-format\n").unwrap();
    assert_eq!(read_lock_info(&info_path), LockHolderInfo::default());

    // Oversized (> 512 bytes)
    let big = format!("pid = 1\ncommand = {}\n", "a".repeat(600));
    fs::write(&info_path, big.as_bytes()).unwrap();
    assert_eq!(read_lock_info(&info_path), LockHolderInfo::default());

    // Valid content
    fs::write(
        &info_path,
        b"pid = 77\ncommand = save\ntimestamp = 1700000000\n",
    )
    .unwrap();
    assert_eq!(
        read_lock_info(&info_path),
        LockHolderInfo {
            pid: Some(77),
            command: Some("save".to_owned()),
            timestamp: Some(1_700_000_000),
        }
    );

    #[cfg(unix)]
    {
        let target = dir.0.join("real-info");
        fs::write(&target, b"pid = 99\ncommand = status\n").unwrap();
        fs::remove_file(&info_path).unwrap();
        std::os::unix::fs::symlink(&target, &info_path).unwrap();
        assert_eq!(read_lock_info(&info_path), LockHolderInfo::default());
    }
}

#[test]
fn open_with_options_records_command_label_and_uses_config_lock_timeout_ms() {
    let dir = TempDir::new();
    let mut repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let mut cfg = repo.config().clone();
    cfg.lock_timeout_ms = Some(25);
    repo.write_config(cfg).unwrap();
    drop(repo);

    let holder = Repo::open_with_options(
        &dir.0,
        LockMode::Write,
        Some(Duration::from_secs(1)),
        Some("save"),
    )
    .unwrap();
    let started = Instant::now();
    // Only test config timeout directly when ORD_TEST_LOCK_WAIT_MS is not set in env.
    if std::env::var_os(LOCK_WAIT_ENV).is_none() {
        let err =
            Repo::open_with_options(&dir.0, LockMode::Write, None, Some("status")).unwrap_err();
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(25), "elapsed={elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "elapsed={elapsed:?}");
        match err {
            CliError::Locked {
                holder_pid,
                holder_command,
                ..
            } => {
                assert_eq!(holder_pid, Some(std::process::id()));
                assert_eq!(holder_command.as_deref(), Some("save"));
            }
            other => panic!("expected CliError::Locked, got {other:?}"),
        }
    }
    drop(holder);
}

#[test]
fn write_lock_records_and_cleans_lock_info_while_readers_leave_it_absent() {
    let dir = TempDir::new();
    let writer = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let ord_dir = dir.0.join(".ord");
    let lock_info_path = ord_dir.join(LOCK_INFO_FILE);
    assert!(
        lock_info_path.is_file(),
        "write lock should create .ord/lock.info"
    );
    let wait = Duration::from_millis(30);
    let started = Instant::now();
    let err = Repo::open_with(&dir.0, LockMode::Write, wait).unwrap_err();
    assert!(started.elapsed() >= wait);
    match err {
        CliError::Locked {
            waited,
            holder_pid,
            holder_command,
            holder_timestamp,
        } => {
            assert!(waited >= wait, "waited={waited:?}");
            assert_eq!(holder_pid, Some(std::process::id()));
            assert_eq!(holder_command.as_deref(), Some("init"));
            assert!(holder_timestamp.is_some());
        }
        other => panic!("expected CliError::Locked, got {other:?}"),
    }
    drop(writer);
    assert!(
        lock_info_path.is_file(),
        "dropping write Repo should keep .ord/lock.info for in-place reuse"
    );
    assert_eq!(
        fs::metadata(&lock_info_path).unwrap().len(),
        0,
        "dropping write Repo should truncate .ord/lock.info to zero bytes"
    );
    assert_eq!(
        read_lock_info(&lock_info_path),
        LockHolderInfo::default(),
        "truncated .ord/lock.info should yield empty LockHolderInfo"
    );
    let temp_files: Vec<_> = fs::read_dir(&ord_dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("lock.info.tmp-"))
        .collect();
    assert!(
        temp_files.is_empty(),
        "in-place lock.info writes must not leave lock.info.tmp-* files: {temp_files:?}"
    );

    // Overwriting a longer pre-existing file trims trailing bytes in place.
    fs::write(
        &lock_info_path,
        b"pid = 999999\ncommand = a-very-long-stale-command-name\ntimestamp = 1700000000\n",
    )
    .unwrap();
    let short_writer =
        Repo::open_with_options(&dir.0, LockMode::Write, Some(wait), Some("s")).unwrap();
    assert_eq!(
        read_lock_info(&lock_info_path).command.as_deref(),
        Some("s"),
        "overwriting lock.info in place should trim stale trailing bytes"
    );
    drop(short_writer);
    assert_eq!(fs::metadata(&lock_info_path).unwrap().len(), 0);

    let r1 = Repo::open_with(&dir.0, LockMode::Read, wait).unwrap();
    let err = Repo::open_with(&dir.0, LockMode::Write, wait).unwrap_err();
    match err {
        CliError::Locked {
            holder_pid,
            holder_command,
            holder_timestamp,
            ..
        } => {
            assert_eq!(holder_pid, None);
            assert_eq!(holder_command, None);
            assert_eq!(holder_timestamp, None);
        }
        other => panic!("expected CliError::Locked without holder metadata, got {other:?}"),
    }
    drop(r1);
}

#[cfg(unix)]
#[test]
fn write_lock_info_refuses_symlink_without_modifying_target() {
    let dir = TempDir::new();
    let target = dir.0.join("target.txt");
    fs::write(&target, b"do-not-overwrite").unwrap();
    let info_path = dir.0.join(LOCK_INFO_FILE);
    std::os::unix::fs::symlink(&target, &info_path).unwrap();

    assert!(write_lock_info(&info_path, Some("status")).is_none());
    assert_eq!(fs::read(&target).unwrap(), b"do-not-overwrite");
}

#[test]
fn config_lock_timeout_ms_round_trips_and_validates() {
    let dir = TempDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let base_cfg = repo.config().clone();
    assert!(!base_cfg.render().contains("lock_timeout_ms"));

    let mut cfg = base_cfg.clone();
    cfg.lock_timeout_ms = Some(2500);
    let rendered = cfg.render();
    assert!(rendered.contains("lock_timeout_ms = 2500\n"), "{rendered}");
    assert_eq!(
        pqvcs_cli_core::repo::Config::parse(rendered.as_bytes()).unwrap(),
        cfg
    );

    let bad_val = format!("{}lock_timeout_ms = -5\n", base_cfg.render());
    assert!(matches!(
        pqvcs_cli_core::repo::Config::parse(bad_val.as_bytes()),
        Err(CliError::Config { ref key, .. }) if key == "lock_timeout_ms"
    ));

    let dup_val = format!("{rendered}lock_timeout_ms = 100\n");
    assert!(matches!(
        pqvcs_cli_core::repo::Config::parse(dup_val.as_bytes()),
        Err(CliError::Config { ref key, .. }) if key == "lock_timeout_ms"
    ));
}

#[test]
fn missing_lock_recovers_on_open_and_stays_read_only_on_nonblocking_probe() {
    let dir = TempDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let primary_ord = repo.dir().to_path_buf();
    let dummy_rev = pqvcs_kernel::hash::ObjectId::of_encoded(HashAlgorithm::Sha384, b"rev");
    drop(repo);

    // Secondary workspace pointing at primary `.ord`.
    let ws2 = TempDir::new();
    let ws2_repo = Repo::init_secondary_workspace(&ws2.0, "ws2", &primary_ord, &dummy_rev).unwrap();
    drop(ws2_repo);

    for root in [&dir.0, &ws2.0] {
        let lock_path = root.join(".ord/lock");
        fs::remove_file(&lock_path).unwrap();
        assert!(!lock_path.exists());

        // Discovery succeeds when `.ord/lock` is missing.
        assert_eq!(
            Repo::discover_dir(root).unwrap().as_deref(),
            Some(primary_ord.as_path())
        );

        // Non-blocking read-only probe reports Missing and does NOT create `.ord/lock`.
        let (_probe_repo, status) = Repo::open_read_only_nonblocking(root).unwrap();
        assert_eq!(status, pqvcs_cli_core::repo::LockProbeStatus::Missing);
        assert!(
            !lock_path.exists(),
            "open_read_only_nonblocking must not create {}",
            lock_path.display()
        );

        // Normal read open recreates `.ord/lock` safely.
        let opened_read = Repo::open(root, LockMode::Read).unwrap();
        assert!(lock_path.is_file(), "read open should recreate .ord/lock");
        drop(opened_read);

        // Delete again and verify normal write open recreates `.ord/lock` safely.
        fs::remove_file(&lock_path).unwrap();
        let opened_write = Repo::open(root, LockMode::Write).unwrap();
        assert!(lock_path.is_file(), "write open should recreate .ord/lock");
        let holder = opened_write.read_lock_info();
        assert_eq!(holder.pid, Some(std::process::id()));
        drop(opened_write);
    }

    // Verify `Repo::open_dir` also recreates missing `.ord/lock`.
    let primary_lock = dir.0.join(".ord/lock");
    fs::remove_file(&primary_lock).unwrap();
    let opened_dir = Repo::open_dir(&dir.0, &primary_ord, LockMode::Read, None, None).unwrap();
    assert!(primary_lock.is_file(), "open_dir should recreate .ord/lock");
    drop(opened_dir);
}

#[test]
fn symlink_or_foreign_owned_lock_file_is_still_refused() {
    let dir = TempDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let primary_ord = repo.dir().to_path_buf();
    let dummy_rev = pqvcs_kernel::hash::ObjectId::of_encoded(HashAlgorithm::Sha384, b"rev");
    drop(repo);

    let ws2 = TempDir::new();
    let ws2_repo = Repo::init_secondary_workspace(&ws2.0, "ws2", &primary_ord, &dummy_rev).unwrap();
    drop(ws2_repo);

    // Foreign-owned `.ord/lock` must be refused by discovery (except primary
    // workspace on Windows, where `discover_dir` intentionally checks only
    // `.ord` as verified by `discover_dir_windows_checks_only_repo_dir_and_rejects_foreign_owner`)
    // and always refused by `open`.
    for (is_primary, root) in [(true, &dir.0), (false, &ws2.0)] {
        let lock_path = root.join(".ord").join("lock");
        let reject_lock = |path: &std::path::Path, _: &pqvcs_cli_core::repo::OwnerCheckSubject| {
            if path == lock_path {
                Err(CliError::io(
                    path,
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, "foreign-owned lock"),
                ))
            } else {
                Ok(())
            }
        };
        if cfg!(not(windows)) || !is_primary {
            assert!(
                Repo::discover_dir_checked(root, reject_lock).is_err(),
                "discover_dir must refuse foreign-owned lock at {}",
                lock_path.display()
            );
        }
        assert!(
            Repo::open_checked(root, LockMode::Read, None, None, reject_lock).is_err(),
            "open must refuse foreign-owned lock at {}",
            lock_path.display()
        );
    }

    // Symlinked `.ord/lock` (both live and dangling) must be refused on Unix.
    #[cfg(unix)]
    for root in [&dir.0, &ws2.0] {
        let lock_path = root.join(".ord/lock");
        let target = root.join("outside-target");
        fs::write(&target, b"not-a-lock").unwrap();
        fs::remove_file(&lock_path).unwrap();
        std::os::unix::fs::symlink(&target, &lock_path).unwrap();

        assert!(
            Repo::discover_dir(root).is_err(),
            "discover_dir must refuse symlink lock at {}",
            lock_path.display()
        );
        assert!(
            Repo::open(root, LockMode::Read).is_err(),
            "open must refuse symlink lock at {}",
            lock_path.display()
        );

        // Dangling symlink must also be refused (never treated as NotFound).
        fs::remove_file(&target).unwrap();
        assert!(
            Repo::discover_dir(root).is_err(),
            "discover_dir must refuse dangling symlink lock at {}",
            lock_path.display()
        );
        assert!(
            Repo::open(root, LockMode::Write).is_err(),
            "open must refuse dangling symlink lock at {}",
            lock_path.display()
        );
    }
}
