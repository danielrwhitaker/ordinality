use super::*;

#[test]
fn sync_pool_reuses_workers_and_reports_first_error() {
    let f = setup();
    let r = root(&f);

    // Production handles share the process-wide pool.
    let shared_a = SyncPool::shared();
    let shared_b = SyncPool::shared();
    assert!(
        shared_a.shares_pool_with(&shared_b),
        "SyncPool::shared() must return handles to the same process-wide pool"
    );

    // Use an isolated pool for deterministic lazy-spawn and worker-count checks.
    let pool = SyncPool::new_isolated();
    let sibling = pool.share_handle();
    assert!(pool.shares_pool_with(&sibling));
    assert_eq!(pool.worker_count(), 0);

    // Single-item batch runs inline without spawning workers.
    let p0 = r.join("single.txt");
    let f0 = File::create_new(&p0).unwrap();
    pool.sync_files(vec![(0, p0, f0)]).unwrap();
    assert_eq!(pool.worker_count(), 0);
    assert_eq!(pool.dispatched_batches(), 0);

    // Small batches up to SYNC_INLINE_THRESHOLD run inline with zero workers.
    let mut inline_batch = Vec::new();
    for i in 0..pqvcs_cli_wc::wc::checkout::sync::SYNC_INLINE_THRESHOLD {
        let p = r.join(format!("inline-{i}.txt"));
        inline_batch.push((i, p.clone(), File::create_new(&p).unwrap()));
    }
    pool.sync_files(inline_batch).unwrap();
    assert_eq!(pool.worker_count(), 0);
    assert_eq!(pool.dispatched_batches(), 0);

    // Inline error reporting still returns the lowest-index failure.
    #[cfg(unix)]
    {
        let first_bad = r.join("inline-missing-1");
        let second_bad = r.join("inline-missing-2");
        let err = pool
            .flush_dirs(vec![r.clone(), first_bad.clone(), second_bad])
            .unwrap_err();
        assert!(
            matches!(err, CliError::Io { ref path, .. } if path == &first_bad),
            "expected deterministic inline error on {first_bad:?}, got {err:?}"
        );
        assert_eq!(pool.worker_count(), 0);
        assert_eq!(pool.dispatched_batches(), 0);
    }

    // Above-threshold batch spawns only as many workers as needed.
    let medium_len = pqvcs_cli_wc::wc::checkout::sync::SYNC_INLINE_THRESHOLD + 2;
    let mut medium = Vec::new();
    for i in 0..medium_len {
        let p = r.join(format!("medium-{i}.txt"));
        medium.push((i, p.clone(), File::create_new(&p).unwrap()));
    }
    pool.sync_files(medium).unwrap();
    assert_eq!(pool.worker_count(), medium_len);
    assert_eq!(pool.dispatched_batches(), 1);

    // Larger batch grows up to SYNC_WORKERS and subsequent batches on a sibling
    // handle reuse the same bounded workers.
    let mut large1 = Vec::new();
    for i in 0..(SYNC_WORKERS + 8) {
        let p = r.join(format!("large1-{i}.txt"));
        large1.push((i, p.clone(), File::create_new(&p).unwrap()));
    }
    pool.sync_files(large1).unwrap();
    assert_eq!(pool.worker_count(), SYNC_WORKERS);

    let mut large2 = Vec::new();
    for i in 0..(SYNC_WORKERS + 8) {
        let p = r.join(format!("large2-{i}.txt"));
        large2.push((i, p.clone(), File::create_new(&p).unwrap()));
    }
    sibling.sync_files(large2).unwrap();
    assert_eq!(pool.worker_count(), SYNC_WORKERS);
    assert_eq!(sibling.worker_count(), SYNC_WORKERS);

    // On Unix, flushing multiple nonexistent directories above the inline
    // threshold fails deterministically with the lowest-index failing path.
    #[cfg(unix)]
    {
        let first_bad = r.join("missing-dir-1");
        let second_bad = r.join("missing-dir-2");
        let mut dirs = vec![r.clone(); pqvcs_cli_wc::wc::checkout::sync::SYNC_INLINE_THRESHOLD];
        dirs.push(first_bad.clone());
        dirs.push(second_bad);
        let err = pool.flush_dirs(dirs).unwrap_err();
        assert!(
            matches!(err, CliError::Io { ref path, .. } if path == &first_bad),
            "expected deterministic worker error on {first_bad:?}, got {err:?}"
        );
    }
}

#[test]
fn sync_pool_concurrent_callers_isolate_errors_and_complete_all_tasks() {
    let f = setup();
    let r = root(&f);
    let pool = SyncPool::new_isolated();
    let batch_len = pqvcs_cli_wc::wc::checkout::sync::SYNC_INLINE_THRESHOLD + 4;
    let threads = 8usize;
    let rounds = 4usize;

    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for tid in 0..threads {
            let handle_pool = pool.share_handle();
            let dir = r.join(format!("t{tid}"));
            fs::create_dir_all(&dir).unwrap();
            handles.push(scope.spawn(move || {
                for round in 0..rounds {
                    // Valid file sync batch must succeed even while sibling
                    // threads are hitting errors on the shared pool.
                    let mut files = Vec::with_capacity(batch_len);
                    for i in 0..batch_len {
                        let p = dir.join(format!("ok-{round}-{i}.txt"));
                        let mut file = File::create_new(&p).unwrap();
                        std::io::Write::write_all(&mut file, b"payload").unwrap();
                        files.push((i, p, file));
                    }
                    handle_pool.sync_files(files).unwrap();

                    // On Linux, also exercise sync_temp_paths with both a
                    // succeeding batch and a failing batch reporting the exact
                    // lowest-index missing temp path.
                    #[cfg(target_os = "linux")]
                    {
                        let mut ok_temps = Vec::with_capacity(batch_len);
                        for i in 0..batch_len {
                            let p = dir.join(format!("ok-{round}-{i}.txt"));
                            ok_temps.push((i, p.clone(), p));
                        }
                        handle_pool.sync_temp_paths(ok_temps).unwrap();

                        let first_bad_abs = dir.join(format!("temp-bad1-{round}.txt"));
                        let second_bad_abs = dir.join(format!("temp-bad2-{round}.txt"));
                        let mut bad_temps = Vec::with_capacity(batch_len);
                        for i in 0..(batch_len - 2) {
                            let p = dir.join(format!("ok-{round}-{i}.txt"));
                            bad_temps.push((i, p.clone(), p));
                        }
                        bad_temps.push((
                            batch_len - 2,
                            first_bad_abs.clone(),
                            dir.join(format!("missing-temp1-{round}")),
                        ));
                        bad_temps.push((
                            batch_len - 1,
                            second_bad_abs,
                            dir.join(format!("missing-temp2-{round}")),
                        ));
                        let err = handle_pool.sync_temp_paths(bad_temps).unwrap_err();
                        assert!(
                            matches!(err, CliError::Io { ref path, .. } if path == &first_bad_abs),
                            "thread {tid} round {round}: expected {first_bad_abs:?}, got {err:?}"
                        );
                    }

                    // On Unix, exercise flush_dirs with both a succeeding batch
                    // and an isolated lowest-index failure.
                    #[cfg(unix)]
                    {
                        let ok_dirs = vec![dir.clone(); batch_len];
                        handle_pool.flush_dirs(ok_dirs).unwrap();

                        let first_bad_dir = dir.join(format!("missing-dir-1-{round}"));
                        let second_bad_dir = dir.join(format!("missing-dir-2-{round}"));
                        let mut bad_dirs = vec![dir.clone(); batch_len - 2];
                        bad_dirs.push(first_bad_dir.clone());
                        bad_dirs.push(second_bad_dir);
                        let err = handle_pool.flush_dirs(bad_dirs).unwrap_err();
                        assert!(
                            matches!(err, CliError::Io { ref path, .. } if path == &first_bad_dir),
                            "thread {tid} round {round}: expected {first_bad_dir:?}, got {err:?}"
                        );
                    }
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
    });

    assert!(
        pool.worker_count() <= SYNC_WORKERS,
        "shared pool exceeded SYNC_WORKERS: {}",
        pool.worker_count()
    );
    assert!(
        pool.worker_count() > 0,
        "expected shared workers to be spawned for above-threshold batches"
    );
}
