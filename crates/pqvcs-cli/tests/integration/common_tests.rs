//! Unit tests for the shared `tests/common` helpers.
//!
//! Kept in `cli_integration` so they run once in default workspace runs rather
//! than being duplicated across `backend_integration` and `fault_integration`.

mod test_dir_tests {
    use std::ffi::OsStr;
    #[cfg(target_os = "linux")]
    use std::path::Path;

    #[cfg(target_os = "linux")]
    use crate::common::disk_tmp_requested;
    use crate::common::{
        disk_tmp_disabled, shard_indices, shard_indices_with_offset, shard_range, Sor, TestDir,
    };

    #[test]
    fn disk_tmp_override_parses_truthy_and_falsy_values() {
        assert!(!disk_tmp_disabled(None));
        assert!(!disk_tmp_disabled(Some(OsStr::new(""))));
        assert!(!disk_tmp_disabled(Some(OsStr::new("0"))));
        assert!(!disk_tmp_disabled(Some(OsStr::new(" 0 "))));
        assert!(disk_tmp_disabled(Some(OsStr::new("1"))));
        assert!(disk_tmp_disabled(Some(OsStr::new("true"))));
    }

    #[test]
    fn test_dir_new_on_disk_uses_temp_dir_and_cleans_up_on_drop() {
        let dir = TestDir::new_on_disk("disk-check");
        let path = dir.path().to_path_buf();
        assert!(path.starts_with(std::env::temp_dir()));
        assert!(path.is_dir());
        std::fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn executable_fixture_dirs_use_temp_dir_and_clean_up_on_drop() {
        let dir = TestDir::new_executable("executable-check");
        let path = dir.path().to_path_buf();
        assert!(path.starts_with(std::env::temp_dir()));
        assert!(path.is_dir());
        std::fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());

        let sor = Sor::new_executable("sor-executable-check");
        let sor_path = sor.dir().to_path_buf();
        assert!(sor_path.starts_with(std::env::temp_dir()));
        drop(sor);
        assert!(!sor_path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_dir_new_uses_dev_shm_when_available_and_cleans_up_on_drop() {
        let dir = TestDir::new("shm-check");
        let path = dir.path().to_path_buf();
        assert!(path.is_dir());
        if disk_tmp_requested() {
            assert!(path.starts_with(std::env::temp_dir()));
        } else if Path::new("/dev/shm").is_dir() {
            assert!(
                path.starts_with(Path::new("/dev/shm")) || path.starts_with(std::env::temp_dir())
            );
        }
        std::fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn shard_indices_partitions_range_without_drops_or_duplicates() {
        for shards in [4usize, 8] {
            for total in [0u32, 1, 3, 4, 8, 10, 100, 256] {
                let mut combined = Vec::new();
                for shard in 0..shards {
                    let indices = shard_indices(total, shard, shards);
                    combined.extend(indices);
                }
                combined.sort_unstable();
                let expected: Vec<u64> = (0..u64::from(total)).collect();
                assert_eq!(combined, expected, "shards={shards}, total={total}");
            }
        }
        for shard in 0..4 {
            assert_eq!(shard_indices(100, shard, 4).len(), 25);
            assert_eq!(shard_indices(4, shard, 4).len(), 1);
        }
        for shard in 0..4 {
            assert_eq!(shard_indices(100, shard, 8).len(), 13);
        }
        for shard in 4..8 {
            assert_eq!(shard_indices(100, shard, 8).len(), 12);
        }
        for shard in 0..8 {
            assert_eq!(shard_indices(256, shard, 8).len(), 32);
        }
        assert_eq!(shard_indices(1, 0, 4), vec![0]);
        assert!(shard_indices(1, 1, 4).is_empty());
        assert!(shard_indices(1, 2, 4).is_empty());
        assert!(shard_indices(1, 3, 4).is_empty());
    }

    #[test]
    fn shard_indices_with_offset_rotates_remainder_without_drops_or_duplicates() {
        for shards in [4usize, 8] {
            for offset in [0usize, 1, 2, 4, 7, 11] {
                for total in [0u32, 1, 3, 8, 10, 100] {
                    let mut combined = Vec::new();
                    for shard in 0..shards {
                        combined.extend(shard_indices_with_offset(total, shard, shards, offset));
                    }
                    combined.sort_unstable();
                    let expected: Vec<u64> = (0..u64::from(total)).collect();
                    assert_eq!(
                        combined, expected,
                        "shards={shards}, offset={offset}, total={total}"
                    );
                }
            }
        }
        // Offsets 0, 2, and 4 distribute the 13-case remainder of 100 across 8
        // shards so every shard receives at most two 13-case suites.
        for shard in 0..8 {
            let export = shard_indices_with_offset(100, shard, 8, 0).len();
            let index = shard_indices_with_offset(100, shard, 8, 2).len();
            let import = shard_indices_with_offset(100, shard, 8, 4).len();
            let heavy_count = [export, index, import]
                .into_iter()
                .filter(|&n| n == 13)
                .count();
            assert!(
                (1..=2).contains(&heavy_count),
                "shard {shard} got {heavy_count} 13-case suites ({export}, {index}, {import})"
            );
        }
    }

    #[test]
    fn shard_range_partitions_range_and_mixes_seed_modes_across_shards() {
        for shards in [4usize, 8] {
            for total in [0u32, 1, 3, 4, 8, 10, 100, 256] {
                let mut combined = Vec::new();
                let mut prev_end = 0u64;
                for shard in 0..shards {
                    let range = shard_range(total, shard, shards);
                    assert_eq!(
                        range.start, prev_end,
                        "non-contiguous shard {shard} for shards={shards}, total={total}"
                    );
                    prev_end = range.end;
                    combined.extend(range);
                }
                let expected: Vec<u64> = (0..u64::from(total)).collect();
                assert_eq!(combined, expected, "shards={shards}, total={total}");
            }
        }
        for shard in 0..4 {
            assert_eq!(shard_range(100, shard, 8).count(), 13);
        }
        for shard in 4..8 {
            assert_eq!(shard_range(100, shard, 8).count(), 12);
        }
        for shard in 0..8 {
            let range = shard_range(100, shard, 8);
            let mut seen_mod8 = [false; 8];
            let mut seen_mod2 = [false; 2];
            for seed in range {
                seen_mod8[(seed % 8) as usize] = true;
                seen_mod2[(seed % 2) as usize] = true;
            }
            assert!(
                seen_mod8.into_iter().all(|seen| seen),
                "shard {shard} missed a seed % 8 mutation mode"
            );
            assert!(
                seen_mod2.into_iter().all(|seen| seen),
                "shard {shard} missed a seed % 2 mode"
            );
        }
        assert_eq!(shard_range(1, 0, 4), 0..1);
        assert!(shard_range(1, 1, 4).is_empty());
        assert!(shard_range(1, 2, 4).is_empty());
        assert!(shard_range(1, 3, 4).is_empty());
    }
}

mod helper_tests {
    use std::panic::catch_unwind;
    use std::process::{ExitStatus, Output};

    use crate::common::{
        assert_checked_action, checked, checked_action, checked_args, join, panic_text, Rng,
    };

    fn fake_output(code: i32, stdout: &[u8], stderr: &[u8]) -> Output {
        #[cfg(unix)]
        let status = {
            use std::os::unix::process::ExitStatusExt;
            ExitStatus::from_raw(code << 8)
        };
        #[cfg(windows)]
        let status = {
            use std::os::windows::process::ExitStatusExt;
            ExitStatus::from_raw(code as u32)
        };
        Output {
            status,
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
        }
    }

    #[test]
    fn join_handles_empty_and_non_empty_prefixes() {
        assert_eq!(join(b"", b"file.txt"), b"file.txt");
        assert_eq!(join(b"dir", b"file.txt"), b"dir/file.txt");
        assert_eq!(join(b"a/b", b"c.bin"), b"a/b/c.bin");
        assert_eq!(join(b"", b""), b"");
        assert_eq!(join(b"dir", b""), b"dir/");
    }

    #[test]
    fn rng_new_and_from_raw_seed_produce_deterministic_splitmix64_vectors() {
        // Unmixed seed 0 matches standard SplitMix64(0).
        let mut raw = Rng::from_raw_seed(0);
        assert_eq!(raw.next_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(raw.next_u64(), 0x6e78_9e6a_a1b9_65f4);

        // Mixed seed 0 starts at 0xD1B5_4A32_D192_ED03 before the first step.
        let mut mixed = Rng::new(0);
        let mut equiv = Rng::from_raw_seed(0xD1B5_4A32_D192_ED03);
        assert_eq!(mixed.next_u64(), equiv.next_u64());
        assert_eq!(mixed.next_u64(), equiv.next_u64());

        // Mixed seed 7 matches the explicit mixing formula.
        let mut mixed7 = Rng::new(7);
        let mut equiv7 =
            Rng::from_raw_seed(7u64.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03);
        assert_eq!(mixed7.next_u64(), equiv7.next_u64());

        // Zero bounds return 0 without panicking or advancing unexpectedly.
        assert_eq!(raw.below(0), 0);
        assert_eq!(raw.below_u64(0), 0);

        // Derived helpers stay in range and are deterministic across copies.
        let mut copy = mixed7;
        for _ in 0..16 {
            assert_eq!(mixed7.range(3, 7), copy.range(3, 7));
            assert_eq!(mixed7.chance(1, 3), copy.chance(1, 3));
            assert_eq!(mixed7.byte(), copy.byte());
            assert_eq!(mixed7.pick(&["a", "b", "c"]), copy.pick(&["a", "b", "c"]));
        }
    }

    #[test]
    fn checked_helpers_return_stdout_on_success() {
        assert_eq!(
            checked(fake_output(0, b"hello", b""), "git", &["status"]),
            b"hello"
        );
        assert_eq!(
            checked(
                fake_output(0, b"owned", b""),
                "ord",
                &[String::from("save")]
            ),
            b"owned"
        );
        assert_eq!(
            checked_args(fake_output(0, b"args-ok", b""), &["status"]),
            b"args-ok"
        );
        assert_eq!(
            checked_action(fake_output(0, b"action-ok", b""), "git checkout"),
            b"action-ok"
        );
        assert_checked_action(&fake_output(0, b"ignored", b""), "git add");
    }

    #[test]
    fn checked_helpers_preserve_exact_panic_formats() {
        let failed = fake_output(1, b"out-bytes", b"err-bytes");
        let status_dbg = format!("{:?}", failed.status);

        let err = catch_unwind(|| {
            checked(
                fake_output(1, b"out-bytes", b"err-bytes"),
                "git",
                &["rev-parse"],
            );
        })
        .unwrap_err();
        assert_eq!(
            panic_text(&*err),
            format!("git [\"rev-parse\"]: {status_dbg}; stdout: out-bytes; stderr: err-bytes")
        );

        let err = catch_unwind(|| {
            checked_args(fake_output(1, b"out-bytes", b"err-bytes"), &["status"]);
        })
        .unwrap_err();
        assert_eq!(
            panic_text(&*err),
            format!("[\"status\"] failed: {status_dbg}\nstdout: out-bytes\nstderr: err-bytes")
        );

        let err = catch_unwind(|| {
            checked_action(fake_output(1, b"out-bytes", b"err-bytes"), "git worktree");
        })
        .unwrap_err();
        assert_eq!(
            panic_text(&*err),
            format!("git worktree: status {status_dbg}\nstdout: out-bytes\nstderr: err-bytes")
        );

        let err = catch_unwind(|| {
            assert_checked_action(&fake_output(1, b"out-bytes", b"err-bytes"), "git add");
        })
        .unwrap_err();
        assert_eq!(
            panic_text(&*err),
            format!("git add: status {status_dbg}, stderr err-bytes")
        );
    }
}
