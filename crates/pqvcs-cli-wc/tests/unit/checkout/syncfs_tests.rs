use super::{current_flat, tree_of, with};
use crate::test_support::{
    assert_no_temp_files, blob, current_tree, file, read, record_restore, root, setup,
    snap_changed as snap, write,
};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_wc::wc::checkout::{checkout, resume_report};
use pqvcs_cli_wc::wc::checkout::{Action, Ctx};
use pqvcs_cli_wc::wc::portable::NameFolding;
use pqvcs_cli_wc::wc::state::{Entry, WcState};
use pqvcs_cli_wc::wc::tree::TreeCache;
use pqvcs_kernel::history::EntryKind;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self};
use std::path::PathBuf;

#[test]
fn linux_syncfs_batches_ten_depths_into_two_barriers_without_staged_file_fstat() {
    let mut f = setup();
    let mut map = current_flat(&f);
    let mut paths = Vec::new();
    let mut prefix = String::new();
    // 16 depths x 2 files = 32 writes (>= LINUX_SYNCFS_WRITE_THRESHOLD) across
    // 16 dirty directories (>= LINUX_SYNCFS_DIR_THRESHOLD).
    let depths = pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_DIR_THRESHOLD;
    let files_per_depth =
        pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_WRITE_THRESHOLD.div_ceil(depths);
    for d in 1..=depths {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(&format!("d{d}"));
        for i in 0..files_per_depth {
            let p = format!("{prefix}/file{d}_{i}.txt");
            map = with(map, &p, Some(file(&f, format!("v1-{p}").as_bytes())));
            paths.push(p);
        }
    }
    let v1 = tree_of(&f, &map);
    let from_init = record_restore(&mut f, &v1);
    checkout(&f.repo, &mut f.idx, &f.device, &from_init, &v1).unwrap();

    // Mutate all files across all depths and restore back to v1.
    for p in &paths {
        write(&f, p, format!("v2-{p}").as_bytes());
    }
    assert!(snap(&mut f));
    let from_v2 = record_restore(&mut f, &v1);

    pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::reset();
    pqvcs_cli_wc::wc::checkout::dir_cache::probe::checkout_probe::reset();
    checkout(&f.repo, &mut f.idx, &f.device, &from_v2, &v1).unwrap();
    let calls = pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count();
    let counts = pqvcs_cli_wc::wc::checkout::dir_cache::probe::checkout_probe::counts();
    assert_eq!(
        calls, 2,
        "expected 1 pre-rename + 1 post-rename syncfs barrier across {depths} depths, got {calls}"
    );
    assert_eq!(
        counts.staged_file_fstats, 0,
        "expected zero per-file fstat fallbacks in syncfs mode"
    );
    assert_no_temp_files(&root(&f));
    for p in &paths {
        assert_eq!(read(&f, p).unwrap(), format!("v1-{p}").as_bytes());
    }
}

#[test]
fn linux_syncfs_splits_waves_on_byte_cap_and_file_count_cap() {
    struct WaveLimitsGuard;
    impl Drop for WaveLimitsGuard {
        fn drop(&mut self) {
            pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::set_wave_limits(None);
        }
    }

    // 1. Byte cap: 32 files of 100 bytes each across 16 depths with max_bytes = 1_200
    // should split into 3 pre-rename waves (12 + 12 + 8) + 1 dirty-dir barrier = 4 calls.
    {
        let mut f = setup();
        let mut map = current_flat(&f);
        let mut paths = Vec::new();
        let mut prefix = String::new();
        let depths = pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_DIR_THRESHOLD;
        let files_per_depth =
            pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_WRITE_THRESHOLD.div_ceil(depths);
        for d in 1..=depths {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&format!("b{d}"));
            for i in 0..files_per_depth {
                let idx = paths.len();
                let p = format!("{prefix}/f{d}_{i}.bin");
                map = with(map, &p, Some(file(&f, &[b'a' + (idx % 26) as u8; 100])));
                paths.push(p);
            }
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        let _guard = WaveLimitsGuard;
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::reset();
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::set_wave_limits(Some((
            1_200,
            pqvcs_cli_wc::wc::checkout::sync::SYNCFS_WAVE_MAX_FILES,
        )));
        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        let calls = pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count();
        assert_eq!(
            calls, 4,
            "expected 3 pre-rename waves (byte cap) + 1 dirty-dir barrier, got {calls}"
        );
        assert_no_temp_files(&root(&f));
        for (idx, p) in paths.iter().enumerate() {
            assert_eq!(read(&f, p).unwrap(), vec![b'a' + (idx % 26) as u8; 100]);
        }
    }

    // 2. File-count cap: 32 small files across 16 depths with max_files = 12
    // should split into 3 pre-rename waves (12 + 12 + 8) + 1 dirty-dir barrier = 4 calls.
    {
        let mut f = setup();
        let mut map = current_flat(&f);
        let mut paths = Vec::new();
        let mut prefix = String::new();
        let depths = pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_DIR_THRESHOLD;
        let files_per_depth =
            pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_WRITE_THRESHOLD.div_ceil(depths);
        for d in 1..=depths {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&format!("c{d}"));
            for i in 0..files_per_depth {
                let idx = paths.len();
                let p = format!("{prefix}/f{d}_{i}.txt");
                map = with(map, &p, Some(file(&f, format!("small-{idx}").as_bytes())));
                paths.push(p);
            }
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        let _guard = WaveLimitsGuard;
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::reset();
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::set_wave_limits(Some((
            pqvcs_cli_wc::wc::checkout::sync::SYNCFS_WAVE_MAX_BYTES,
            12,
        )));
        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        let calls = pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count();
        assert_eq!(
            calls, 4,
            "expected 3 pre-rename waves (file-count cap) + 1 dirty-dir barrier, got {calls}"
        );
        assert_no_temp_files(&root(&f));
        for (idx, p) in paths.iter().enumerate() {
            assert_eq!(read(&f, p).unwrap(), format!("small-{idx}").as_bytes());
        }
    }
}

#[test]
fn linux_syncfs_lazy_fallback_temps_syncs_wave_and_switches_remaining_writes() {
    struct WaveLimitsGuard;
    impl Drop for WaveLimitsGuard {
        fn drop(&mut self) {
            pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::set_wave_limits(None);
        }
    }

    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ] {
        let mut f = setup();
        let mut map = current_flat(&f);
        let mut reg_paths = Vec::new();
        // Mix regular files across depths and a dangling symlink in the first wave
        // so lazy fallback_temps syncs all staged regular files, skips real symlinks,
        // and falls back to WRITE_BATCH_SIZE for remaining writes without another syncfs.
        map = with(
            map,
            "dangling_link",
            Some(Entry {
                kind: EntryKind::Symlink,
                target: blob(&f, b"nonexistent-target"),
            }),
        );
        let mut prefix = String::new();
        let depths = 8;
        let files_per_depth =
            pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_WRITE_THRESHOLD.div_ceil(depths);
        for d in 1..=depths {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&format!("k{d}"));
            for i in 0..files_per_depth {
                let idx = reg_paths.len();
                let p = format!("{prefix}/item{d}_{i}.txt");
                map = with(map, &p, Some(file(&f, format!("payload-{idx}").as_bytes())));
                reg_paths.push(p);
            }
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        let _guard = WaveLimitsGuard;
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::reset();
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::set_wave_limits(Some((
            pqvcs_cli_wc::wc::checkout::sync::SYNCFS_WAVE_MAX_BYTES,
            8,
        )));
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::fail_on_call_errno(0, errno);
        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        assert_eq!(
            pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count(),
            1,
            "syncfs should be disabled after errno {errno}"
        );
        assert_no_temp_files(&root(&f));
        assert_eq!(
            fs::read_link(root(&f).join("dangling_link")).unwrap(),
            PathBuf::from("nonexistent-target")
        );
        for (idx, p) in reg_paths.iter().enumerate() {
            assert_eq!(read(&f, p).unwrap(), format!("payload-{idx}").as_bytes());
        }
    }
}

#[test]
fn linux_syncfs_multi_device_barriers_without_per_file_fstat() {
    let mut f = setup();
    let wc_root = root(&f);
    fs::create_dir_all(wc_root.join("dev_a")).unwrap();
    fs::create_dir_all(wc_root.join("dev_b/sub")).unwrap();

    let per_dev = pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_WRITE_THRESHOLD.div_ceil(2);
    let mut writes = Vec::with_capacity(per_dev * 2);
    for i in 0..per_dev {
        writes.push((
            format!("dev_a/f{i:02}.txt").into_bytes(),
            file(&f, format!("alpha-{i}").as_bytes()),
        ));
    }
    for i in 0..per_dev {
        writes.push((
            format!("dev_b/sub/g{i:02}.txt").into_bytes(),
            file(&f, format!("beta-{i}").as_bytes()),
        ));
    }
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();

    // Populate dir_cache for both mounts and assign a distinct st_dev to dev_b/sub.
    assert!(ctx.is_real_dir_cached(b"dev_a").unwrap());
    assert!(ctx.is_real_dir_cached(b"dev_b/sub").unwrap());
    let dev_a = ctx.dir_cache.cached_dev(b"dev_a").unwrap().unwrap();
    assert!(ctx
        .dir_cache
        .set_cached_dev_for_test(b"dev_b/sub", dev_a ^ 0x55AA));

    let actions: HashMap<Vec<u8>, Action> = writes
        .iter()
        .map(|(p, _)| (p.clone(), Action::Proceed))
        .collect();

    pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::reset();
    pqvcs_cli_wc::wc::checkout::dir_cache::probe::checkout_probe::reset();
    ctx.write_entries(&writes, &actions).unwrap();
    let calls = pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count();
    let counts = pqvcs_cli_wc::wc::checkout::dir_cache::probe::checkout_probe::counts();
    drop(ctx);

    assert_eq!(
        calls, 2,
        "expected one pre-rename syncfs barrier per unique st_dev, got {calls}"
    );
    assert_eq!(
        counts.staged_file_fstats, 0,
        "expected zero per-file fstat calls when parent st_dev is cached"
    );
    assert_no_temp_files(&wc_root);
    for i in 0..per_dev {
        assert_eq!(
            read(&f, &format!("dev_a/f{i:02}.txt")).unwrap(),
            format!("alpha-{i}").as_bytes()
        );
        assert_eq!(
            read(&f, &format!("dev_b/sub/g{i:02}.txt")).unwrap(),
            format!("beta-{i}").as_bytes()
        );
    }
}

#[test]
fn linux_syncfs_flushes_wave_early_on_ancestor_conflict() {
    let mut f = setup();
    let wc_root = root(&f);
    let e_parent = file(&f, b"parent-file");
    let e_child = file(&f, b"child-file");
    let mut writes = vec![(b"pkg".to_vec(), e_parent)];
    for i in 0..pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_WRITE_THRESHOLD.saturating_sub(2) {
        writes.push((
            format!("other{i:02}.txt").into_bytes(),
            file(&f, format!("other-{i}").as_bytes()),
        ));
    }
    writes.push((b"PKG/child.txt".to_vec(), e_child));
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    // Simulate a name-folding volume where `pkg` and `PKG/child.txt` share a
    // folded ancestor key so the wave must flush after `pkg` before staging `PKG/child.txt`.
    ctx.folding = NameFolding {
        case: true,
        ..NameFolding::default()
    };

    let actions: HashMap<Vec<u8>, Action> = writes
        .iter()
        .map(|(p, _)| (p.clone(), Action::Proceed))
        .collect();

    pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::reset();
    ctx.write_entries(&writes, &actions).unwrap();
    let calls = pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count();
    drop(ctx);

    assert_eq!(
        calls, 2,
        "expected ancestor conflict to split writes into 2 pre-rename syncfs waves, got {calls}"
    );
    assert_no_temp_files(&wc_root);
    assert_eq!(read(&f, "pkg").unwrap(), b"parent-file");
    assert_eq!(read(&f, "PKG/child.txt").unwrap(), b"child-file");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_small_checkouts_skip_syncfs_below_thresholds() {
    // 1. Single-file checkout invokes zero syncfs calls.
    let mut f = setup();
    let mut map = current_flat(&f);
    map = with(map, "only.txt", Some(file(&f, b"single-file-payload")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::reset();
    checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
    assert_eq!(
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count(),
        0
    );
    assert_no_temp_files(&root(&f));
    assert_eq!(read(&f, "only.txt").unwrap(), b"single-file-payload");

    // 2. Multi-file checkout just below both thresholds (31 writes < 32 and
    //    15 surviving dirty dirs: root + 14 subdirs < 16) invokes zero syncfs calls.
    let mut map2 = current_flat(&f);
    let mut small_paths = Vec::new();
    for i in 0..(pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_WRITE_THRESHOLD - 1) {
        let d = i % (pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_DIR_THRESHOLD - 2);
        let p = format!("small{d:02}/f{i:02}.txt");
        map2 = with(map2, &p, Some(file(&f, format!("small-{p}").as_bytes())));
        small_paths.push(p);
    }
    let to2 = tree_of(&f, &map2);
    let from2 = record_restore(&mut f, &to2);

    pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::reset();
    checkout(&f.repo, &mut f.idx, &f.device, &from2, &to2).unwrap();
    assert_eq!(
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count(),
        0
    );
    assert_no_temp_files(&root(&f));
    for p in &small_paths {
        assert_eq!(read(&f, p).unwrap(), format!("small-{p}").as_bytes());
    }

    // 3. Checkout at the file threshold (32 files) in a single directory (< 16 dirs)
    //    invokes syncfs for writes (1) and uses flush_dir_raw for the directory (0).
    let mut map3 = current_flat(&f);
    let mut flat_paths = Vec::new();
    for i in 0..pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_WRITE_THRESHOLD {
        let p = format!("flat{i:02}.txt");
        map3 = with(map3, &p, Some(file(&f, format!("flat-{p}").as_bytes())));
        flat_paths.push(p);
    }
    let to3 = tree_of(&f, &map3);
    let from3 = record_restore(&mut f, &to3);

    pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::reset();
    checkout(&f.repo, &mut f.idx, &f.device, &from3, &to3).unwrap();
    assert_eq!(
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count(),
        1
    );
    assert_no_temp_files(&root(&f));
    for p in &flat_paths {
        assert_eq!(read(&f, p).unwrap(), format!("flat-{p}").as_bytes());
    }
}

#[test]
fn linux_syncfs_error_cleans_up_uncommitted_temp_files() {
    let mut f = setup();
    let paths: Vec<String> = (0..pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_WRITE_THRESHOLD)
        .map(|i| format!("d{}/f{i:02}.txt", i % 4))
        .collect();
    for p in &paths {
        write(&f, p, b"v1");
    }
    assert!(snap(&mut f));

    let mut map = current_flat(&f);
    for p in &paths {
        map = with(map, p, Some(file(&f, format!("v2-{p}").as_bytes())));
    }
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::fail_on_call(0);
    let err = checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap_err();
    assert_eq!(
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count(),
        1
    );
    assert!(
        matches!(err, CliError::Io { .. }),
        "unexpected error: {err:?}"
    );
    assert_no_temp_files(&root(&f));
    for p in &paths {
        assert_eq!(read(&f, p).unwrap(), b"v1");
    }

    // Resuming after the transient syncfs error completes the checkout.
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(report.written.len(), paths.len());
    assert_no_temp_files(&root(&f));
    for p in &paths {
        assert_eq!(read(&f, p).unwrap(), format!("v2-{p}").as_bytes());
    }
}
