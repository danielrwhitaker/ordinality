use super::*;

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqvcs-bench-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn share_splits_evenly_and_sums() {
    for (total, writers) in [(50, 1), (50, 16), (50, 128), (7, 3), (1, 1024)] {
        let sum: usize = (0..writers).map(|i| share(total, writers, i)).sum();
        assert_eq!(sum, total);
        let counts: Vec<usize> = (0..writers).map(|i| share(total, writers, i)).collect();
        let (lo, hi) = (counts.iter().min().unwrap(), counts.iter().max().unwrap());
        assert!(hi - lo <= 1);
    }
}

#[test]
fn log_configs_measure_every_metric_and_match_the_file_size() {
    for algorithm in [Algorithm::Composite, Algorithm::MlDsa87] {
        let dir = tmp(algorithm.label());
        let path = dir.join("repo.log");
        let config = RunConfig {
            seed: 3,
            writers: 4,
            change_size: 500,
            actions: 10,
            batch_size: 4,
        };
        let pool = generate_keys(algorithm.profile().unwrap(), 4).unwrap();
        let log_key = KeyPair::generate(algorithm.profile().unwrap()).unwrap();
        let r = run_log_config(algorithm, &pool, &log_key, &config, &path).unwrap();
        assert_eq!(r.actions, 10);
        assert!(r.append_ns.is_some() && r.bytes_per_action.is_some());
        let share = r.signature_share.unwrap();
        assert!(share > 0.0 && share < 1.0, "share {share}");
        // The reported sizes are what the file holds: the per-entry sizes
        // (with framing) add up to the file length, and their median and
        // maximum are the reported ones.
        let file_len = std::fs::metadata(&path).unwrap().len();
        let (storage, _) = FileLogStorage::open(&path).unwrap();
        let mut sizes: Vec<u64> = pqvcs_kernel::log::LogStorage::iter(&storage)
            .map(|e| e.unwrap().encode().unwrap().len() as u64 + FRAME_OVERHEAD)
            .collect();
        assert_eq!(sizes.len(), 10);
        assert_eq!(sizes.iter().sum::<u64>(), file_len);
        sizes.sort_unstable();
        let b = r.bytes_per_action.unwrap();
        assert_eq!(b.max, *sizes.last().unwrap());
        assert_eq!(b.median, sizes[4]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn strict_signatures_are_one_fixed_length_and_composite_are_longer() {
    let dir = tmp("lengths");
    let config = RunConfig {
        seed: 1,
        writers: 2,
        change_size: 500,
        actions: 6,
        batch_size: 4,
    };
    let mut lens = Vec::new();
    for algorithm in [Algorithm::Composite, Algorithm::MlDsa87] {
        let pool = generate_keys(algorithm.profile().unwrap(), 2).unwrap();
        let path = dir.join(format!("{}.log", algorithm.label()));
        let log_key = KeyPair::generate(algorithm.profile().unwrap()).unwrap();
        lens.push(
            run_log_config(algorithm, &pool, &log_key, &config, &path)
                .unwrap()
                .signature_bytes,
        );
    }
    assert_eq!(lens[1].median, lens[1].max);
    assert!(lens[0].median > lens[1].median);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ecdsa_is_measured_as_a_raw_primitive() {
    let config = RunConfig {
        seed: 2,
        writers: 3,
        change_size: 500,
        actions: 9,
        batch_size: 4,
    };
    let r = run_ecdsa_config(&config).unwrap();
    assert_eq!(r.actions, 9);
    assert!(r.append_ns.is_none() && r.bytes_per_action.is_none());
    assert!(r.signature_share.is_none());
    assert!(r.checkpoint_ns.is_none() && r.full_log_verify_ns.is_none());
    assert!(r.throughput > 0.0);
    assert!(r.signature_bytes.max <= 104);
}

#[test]
fn more_writers_than_actions_runs_one_action_each() {
    let dir = tmp("many");
    let config = RunConfig {
        seed: 5,
        writers: 64,
        change_size: 500,
        actions: 5,
        batch_size: 4,
    };
    let pool = generate_keys(Profile::Strict, 64).unwrap();
    let log_key = KeyPair::generate(Profile::Strict).unwrap();
    let r = run_log_config(
        Algorithm::MlDsa87,
        &pool,
        &log_key,
        &config,
        &dir.join("r.log"),
    )
    .unwrap();
    assert_eq!((r.writers, r.actions), (64, 5));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn zero_actions_or_writers_is_an_error() {
    let mut config = RunConfig {
        seed: 1,
        writers: 1,
        change_size: 500,
        actions: 0,
        batch_size: 4,
    };
    assert!(matches!(
        run_ecdsa_config(&config),
        Err(BenchError::Config(_))
    ));
    config.actions = 1;
    config.writers = 0;
    assert!(matches!(
        run_ecdsa_config(&config),
        Err(BenchError::Config(_))
    ));
}

#[test]
fn checkpoints_cover_every_entry_and_the_log_verifies() {
    for algorithm in [Algorithm::Composite, Algorithm::MlDsa87] {
        let dir = tmp(&format!("ckpt-{}", algorithm.label()));
        let pool = generate_keys(algorithm.profile().unwrap(), 3).unwrap();
        let log_key = KeyPair::generate(algorithm.profile().unwrap()).unwrap();
        // 10 actions in batches of 4: closes at lengths 4 and 8, then a final partial batch.
        let config = RunConfig {
            seed: 9,
            writers: 3,
            change_size: 500,
            actions: 10,
            batch_size: 4,
        };
        let r = run_log_config(algorithm, &pool, &log_key, &config, &dir.join("r.log")).unwrap();
        assert_eq!(r.checkpoints, 3);
        assert!(r.checkpoint_ns.is_some());
        assert!(r.full_log_verify_ns.unwrap() > 0);
        assert!(r.throughput > 0.0 && r.throughput.is_finite());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn batch_count_is_full_batches_plus_a_partial_one() {
    let dir = tmp("batches");
    let pool = generate_keys(Profile::Strict, 2).unwrap();
    let log_key = KeyPair::generate(Profile::Strict).unwrap();
    let run = |actions, batch_size, name: &str| {
        let config = RunConfig {
            seed: 4,
            writers: 2,
            change_size: 500,
            actions,
            batch_size,
        };
        run_log_config(
            Algorithm::MlDsa87,
            &pool,
            &log_key,
            &config,
            &dir.join(name),
        )
        .unwrap()
        .checkpoints
    };
    assert_eq!(run(10, 4, "a.log"), 3);
    // An exact multiple closes no extra batch; a batch size above the log length closes one.
    assert_eq!(run(8, 4, "b.log"), 2);
    assert_eq!(run(3, 100, "c.log"), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_zero_batch_size_is_an_error() {
    let dir = tmp("zero-batch");
    let pool = generate_keys(Profile::Strict, 1).unwrap();
    let log_key = KeyPair::generate(Profile::Strict).unwrap();
    let config = RunConfig {
        seed: 1,
        writers: 1,
        change_size: 500,
        actions: 2,
        batch_size: 0,
    };
    let r = run_log_config(
        Algorithm::MlDsa87,
        &pool,
        &log_key,
        &config,
        &dir.join("r.log"),
    );
    assert!(matches!(r, Err(BenchError::Config(_))));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_log_key_of_the_other_profile_is_an_error() {
    let dir = tmp("wrong-key");
    let pool = generate_keys(Profile::Strict, 1).unwrap();
    let log_key = KeyPair::generate(Profile::Default).unwrap();
    let config = RunConfig {
        seed: 1,
        writers: 1,
        change_size: 500,
        actions: 2,
        batch_size: 1,
    };
    let r = run_log_config(
        Algorithm::MlDsa87,
        &pool,
        &log_key,
        &config,
        &dir.join("r.log"),
    );
    assert!(matches!(
        r,
        Err(BenchError::Kernel(KernelError::ProfileMismatch { .. }))
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}
