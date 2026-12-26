use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::log::{FileLogStorage, LogStorage, OpenReport, StoredEntry};
use std::path::{Path, PathBuf};

use std::fs;

use crate::log_backend_tests::entry;
use pqvcs_kernel_test_support::unit_test_dir::TestDir;

/// A log file path in a fresh directory.
fn log_path(dir: &TestDir) -> PathBuf {
    dir.path().join("log.bin")
}

/// Writes `n` entries and returns them with each frame's start offset.
fn write_log(path: &Path, n: u8) -> (Vec<StoredEntry>, Vec<u64>) {
    let (mut log, report) = FileLogStorage::open(path).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    let mut starts = Vec::new();
    let entries: Vec<_> = (0..n).map(entry).collect();
    for e in &entries {
        starts.push(log.end);
        log.append(e).unwrap();
    }
    (entries, starts)
}

fn read_all(log: &FileLogStorage) -> Vec<StoredEntry> {
    log.iter().map(Result::unwrap).collect()
}

/// Every file in `dir` that is a sidecar of `log.bin`, sorted.
fn sidecars(dir: &TestDir) -> Vec<PathBuf> {
    let mut found: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("log.bin.discarded-")
        })
        .collect();
    found.sort();
    found
}

/// Checks a report that discarded `expected` bytes at `offset`: its numbers,
/// the sidecar's name and its contents. Returns the sidecar's path and
/// removes nothing.
fn check_discard(dir: &TestDir, report: &OpenReport, offset: usize, expected: &[u8]) -> PathBuf {
    assert_eq!(report.discarded_tail_bytes, expected.len() as u64);
    assert_eq!(report.discarded_tail_offset, offset as u64);
    let sidecar = report.sidecar.clone().expect("a sidecar");
    assert_eq!(sidecar.parent().unwrap(), dir.path());
    let name = sidecar.file_name().unwrap().to_string_lossy().into_owned();
    let rest = name.strip_prefix("log.bin.discarded-").expect("name");
    let (ms, at) = rest.split_once('-').expect("ms-offset");
    assert!(ms.parse::<u64>().unwrap() > 1_600_000_000_000, "{name}");
    assert_eq!(at.parse::<u64>().unwrap(), offset as u64, "{name}");
    assert_eq!(fs::read(&sidecar).unwrap(), expected, "sidecar contents");
    sidecar
}

/// Checks a report that discarded nothing.
fn check_clean(report: &OpenReport, len: usize) {
    assert_eq!(report.discarded_tail_bytes, 0);
    assert_eq!(report.discarded_tail_offset, len as u64);
    assert_eq!(report.sidecar, None);
}

#[test]
fn reopen_returns_exactly_the_appended_entries() {
    let dir = TestDir::new("log-reopen");
    let path = log_path(&dir);
    let (entries, _) = write_log(&path, 6);
    let len = fs::metadata(&path).unwrap().len() as usize;
    let (log, report) = FileLogStorage::open(&path).unwrap();
    check_clean(&report, len);
    assert!(sidecars(&dir).is_empty());
    assert_eq!(log.len(), 6);
    assert_eq!(read_all(&log), entries);
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(&log.get(i as u64).unwrap(), e);
    }
    for index in [6, 7, u64::MAX] {
        assert!(matches!(log.get(index), Err(KernelError::InvalidParams(_))));
    }
}

#[test]
fn a_new_file_is_an_empty_log() {
    let dir = TestDir::new("log-new");
    let path = log_path(&dir);
    assert!(!path.exists());
    let (log, report) = FileLogStorage::open(&path).unwrap();
    assert!(path.exists());
    assert!(log.is_empty());
    check_clean(&report, 0);
    assert_eq!(log.iter().count(), 0);
    drop(log);
    let (log, _) = FileLogStorage::open(&path).unwrap();
    assert!(log.is_empty());
}

#[test]
fn a_missing_directory_is_an_io_error() {
    let dir = TestDir::new("log-nodir");
    let path = dir.path().join("missing").join("log.bin");
    assert!(matches!(
        FileLogStorage::open(path),
        Err(KernelError::Io(_))
    ));
}

#[test]
fn frames_are_length_entry_bytes_and_crc32c() {
    let dir = TestDir::new("log-frame");
    let path = log_path(&dir);
    let (entries, _) = write_log(&path, 2);
    let mut expected = Vec::new();
    for e in &entries {
        let body = e.encode().unwrap();
        expected.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        expected.extend_from_slice(&body);
        expected.extend_from_slice(&crc32c::crc32c(&body).to_be_bytes());
    }
    assert_eq!(fs::read(&path).unwrap(), expected);
}

#[test]
fn appending_only_adds_bytes_at_the_end() {
    let dir = TestDir::new("log-append-only");
    let path = log_path(&dir);
    let (mut log, _) = FileLogStorage::open(&path).unwrap();
    let mut before = Vec::new();
    for i in 0..5 {
        log.append(&entry(i)).unwrap();
        let after = fs::read(&path).unwrap();
        assert!(after.starts_with(&before));
        assert!(after.len() > before.len());
        before = after;
    }
}

#[test]
fn a_torn_final_frame_is_moved_to_a_sidecar_on_reopen() {
    let dir = TestDir::new("log-torn");
    let path = log_path(&dir);
    let (entries, starts) = write_log(&path, 4);
    let full = fs::read(&path).unwrap();
    let last_start = usize::try_from(*starts.last().unwrap()).unwrap();
    // Cut the last frame after every possible number of bytes.
    for kept in 0..full.len() - last_start {
        fs::write(&path, &full[..last_start + kept]).unwrap();
        let (mut log, report) = FileLogStorage::open(&path).unwrap();
        if kept == 0 {
            check_clean(&report, last_start);
        } else {
            let sidecar = check_discard(
                &dir,
                &report,
                last_start,
                &full[last_start..last_start + kept],
            );
            fs::remove_file(sidecar).unwrap();
        }
        assert_eq!(read_all(&log), entries[..3], "kept {kept}");
        assert_eq!(fs::metadata(&path).unwrap().len(), last_start as u64);
        // The log accepts the entry again, and a reopen sees all four.
        log.append(&entries[3]).unwrap();
        drop(log);
        let (log, report) = FileLogStorage::open(&path).unwrap();
        check_clean(&report, full.len());
        assert_eq!(read_all(&log), entries);
        assert_eq!(fs::read(&path).unwrap(), full);
        assert!(sidecars(&dir).is_empty());
    }
}

#[test]
fn a_final_frame_that_fails_its_crc_is_moved_to_a_sidecar() {
    let dir = TestDir::new("log-final-crc");
    let path = log_path(&dir);
    let (entries, starts) = write_log(&path, 3);
    let full = fs::read(&path).unwrap();
    let last_start = usize::try_from(*starts.last().unwrap()).unwrap();
    // Any flipped byte after the length prefix, including in the CRC.
    for at in last_start + 4..full.len() {
        let mut bad = full.clone();
        bad[at] ^= 0x40;
        fs::write(&path, &bad).unwrap();
        let (log, report) = FileLogStorage::open(&path).unwrap();
        let sidecar = check_discard(&dir, &report, last_start, &bad[last_start..]);
        fs::remove_file(sidecar).unwrap();
        assert_eq!(read_all(&log), entries[..2]);
        assert_eq!(fs::read(&path).unwrap(), full[..last_start]);
    }
}

#[test]
fn a_corrupted_middle_frame_is_reported_and_nothing_is_changed() {
    let dir = TestDir::new("log-middle");
    let path = log_path(&dir);
    let (_, starts) = write_log(&path, 3);
    let full = fs::read(&path).unwrap();
    let (start, next) = (
        usize::try_from(starts[1]).unwrap(),
        usize::try_from(starts[2]).unwrap(),
    );
    // Any flipped byte of the middle frame after its length prefix.
    for at in start + 4..next {
        let mut bad = full.clone();
        bad[at] ^= 0x01;
        fs::write(&path, &bad).unwrap();
        assert!(
            matches!(
                FileLogStorage::open(&path),
                Err(KernelError::Corrupt { index: 1 })
            ),
            "byte {at}"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            bad,
            "open must not change the file"
        );
        assert!(sidecars(&dir).is_empty(), "no sidecar for corruption");
    }
}

#[test]
fn a_damaged_first_frame_is_index_zero() {
    let dir = TestDir::new("log-first");
    let path = log_path(&dir);
    write_log(&path, 2);
    let mut bytes = fs::read(&path).unwrap();
    bytes[10] ^= 0xff;
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        FileLogStorage::open(&path),
        Err(KernelError::Corrupt { index: 0 })
    ));
}

/// A frame with a valid CRC around `body`.
fn frame_around(body: &[u8]) -> Vec<u8> {
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    frame.extend_from_slice(&crc32c::crc32c(body).to_be_bytes());
    frame
}

#[test]
fn a_frame_with_a_good_crc_that_does_not_decode_is_corrupt() {
    let dir = TestDir::new("log-undecodable");
    let path = log_path(&dir);
    write_log(&path, 2);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(&frame_around(b"not a stored entry"));
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        FileLogStorage::open(&path),
        Err(KernelError::Corrupt { index: 2 })
    ));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert!(sidecars(&dir).is_empty());
}

#[test]
fn zero_filled_tails_are_moved_to_a_sidecar() {
    for zeros in [1usize, 3, 4, 7, 8, 9, 12, 4096, 10_000] {
        let dir = TestDir::new("log-zero-tail");
        let path = log_path(&dir);
        let (entries, _) = write_log(&path, 3);
        let clean = fs::read(&path).unwrap();
        let mut bytes = clean.clone();
        bytes.resize(clean.len() + zeros, 0);
        fs::write(&path, &bytes).unwrap();
        let (mut log, report) = FileLogStorage::open(&path).unwrap();
        check_discard(&dir, &report, clean.len(), &vec![0; zeros]);
        assert_eq!(read_all(&log), entries, "{zeros} zero bytes");
        assert_eq!(fs::read(&path).unwrap(), clean);
        // The log works as before.
        log.append(&entry(9)).unwrap();
        drop(log);
        let (log, report) = FileLogStorage::open(&path).unwrap();
        assert_eq!(report.discarded_tail_bytes, 0);
        assert_eq!(log.len(), 4);
    }
}

#[test]
fn a_log_that_is_only_zeros_is_an_empty_log_with_a_sidecar() {
    let dir = TestDir::new("log-all-zero");
    let path = log_path(&dir);
    fs::write(&path, [0u8; 64]).unwrap();
    let (log, report) = FileLogStorage::open(&path).unwrap();
    check_discard(&dir, &report, 0, &[0; 64]);
    assert!(log.is_empty());
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
}

#[test]
fn zeros_followed_by_data_are_corrupt_not_a_tail() {
    let dir = TestDir::new("log-zero-then-data");
    let path = log_path(&dir);
    write_log(&path, 2);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0; 8]);
    bytes.extend_from_slice(&[0, 0, 0, 1, 0xff]);
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        FileLogStorage::open(&path),
        Err(KernelError::Corrupt { index: 2 })
    ));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert!(sidecars(&dir).is_empty());
}

#[test]
fn a_damaged_middle_length_prefix_past_the_end_keeps_every_byte_in_the_sidecar() {
    for prefix in [
        u32::MAX.to_be_bytes(),
        0x7fff_0000u32.to_be_bytes(),
        // Just past the end of the file.
        [0, 0, 0xff, 0xff],
    ] {
        let dir = TestDir::new("log-bad-prefix");
        let path = log_path(&dir);
        let (entries, starts) = write_log(&path, 4);
        let mut damaged = fs::read(&path).unwrap();
        let middle = usize::try_from(starts[1]).unwrap();
        damaged[middle..middle + 4].copy_from_slice(&prefix);
        assert!(
            u64::from(u32::from_be_bytes(prefix)) + 8 > (damaged.len() - middle) as u64,
            "the prefix must point past the end"
        );
        fs::write(&path, &damaged).unwrap();
        let (log, report) = FileLogStorage::open(&path).unwrap();
        // Acknowledged entries 1 to 3 are cut off from the log, not deleted:
        // the sidecar holds the whole region, damaged prefix included.
        let sidecar = check_discard(&dir, &report, middle, &damaged[middle..]);
        assert_eq!(read_all(&log), entries[..1]);
        let mut rebuilt = fs::read(&path).unwrap();
        rebuilt.extend_from_slice(&fs::read(sidecar).unwrap());
        assert_eq!(rebuilt, damaged, "log + sidecar are the original bytes");
    }
}

#[test]
fn a_huge_length_prefix_is_a_torn_tail_and_allocates_nothing() {
    let dir = TestDir::new("log-huge");
    let path = log_path(&dir);
    let (entries, _) = write_log(&path, 2);
    let clean = fs::read(&path).unwrap();
    let mut tail = u32::MAX.to_be_bytes().to_vec();
    tail.extend_from_slice(&[0xab; 10]);
    let mut bytes = clean.clone();
    bytes.extend_from_slice(&tail);
    fs::write(&path, &bytes).unwrap();
    let (log, report) = FileLogStorage::open(&path).unwrap();
    check_discard(&dir, &report, clean.len(), &tail);
    assert_eq!(read_all(&log), entries);
    assert_eq!(fs::read(&path).unwrap(), clean);
}

#[test]
fn a_partial_length_prefix_is_a_torn_tail() {
    let dir = TestDir::new("log-prefix");
    let path = log_path(&dir);
    let (entries, _) = write_log(&path, 1);
    let clean = fs::read(&path).unwrap();
    let mut bytes = clean.clone();
    bytes.extend_from_slice(&[0, 0, 1]);
    fs::write(&path, &bytes).unwrap();
    let (log, report) = FileLogStorage::open(&path).unwrap();
    check_discard(&dir, &report, clean.len(), &[0, 0, 1]);
    assert_eq!(read_all(&log), entries);
}

#[test]
fn a_taken_sidecar_name_moves_on_instead_of_overwriting() {
    let dir = TestDir::new("log-name-taken");
    let path = log_path(&dir);
    write_log(&path, 1);
    let clean = fs::read(&path).unwrap();
    let mut sidecars_seen = Vec::new();
    // Repeated recoveries at the same offset, some within the same millisecond.
    for i in 0..20u8 {
        let mut bytes = clean.clone();
        bytes.extend_from_slice(&[0xee, i]);
        fs::write(&path, &bytes).unwrap();
        let (_, report) = FileLogStorage::open(&path).unwrap();
        let sidecar = report.sidecar.unwrap();
        assert_eq!(fs::read(&sidecar).unwrap(), [0xee, i]);
        assert!(!sidecars_seen.contains(&sidecar));
        sidecars_seen.push(sidecar);
    }
    // Every earlier sidecar still has its own bytes.
    for (i, sidecar) in sidecars_seen.iter().enumerate() {
        assert_eq!(fs::read(sidecar).unwrap(), [0xee, i as u8]);
    }
}

/// A sidecar name that is too long for the filesystem makes creating the
/// sidecar fail on every platform, with the log file itself still fine:
/// the log's name is under the 255-byte limit, the sidecar's is over it.
/// (A read-only directory doesn't stop file creation on Windows.)
#[test]
fn failing_to_write_the_sidecar_leaves_the_log_unchanged() {
    let dir = TestDir::new("log-sidecar-fails");
    let path = dir.path().join(format!("{}.bin", "a".repeat(240)));
    write_log(&path, 3);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0xab; 20]);
    fs::write(&path, &bytes).unwrap();
    let before: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();

    assert!(matches!(
        FileLogStorage::open(&path),
        Err(KernelError::Io(_))
    ));

    assert_eq!(fs::read(&path).unwrap(), bytes, "log file is unchanged");
    let after: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(after, before, "no sidecar was left behind");
}

#[test]
fn reading_a_frame_changed_after_open_is_corrupt() {
    let dir = TestDir::new("log-changed");
    let path = log_path(&dir);
    let (_, starts) = write_log(&path, 3);
    let (log, _) = FileLogStorage::open(&path).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    bytes[usize::try_from(starts[1]).unwrap() + 8] ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert!(log.get(0).is_ok());
    assert!(matches!(log.get(1), Err(KernelError::Corrupt { index: 1 })));
    let items: Vec<_> = log.iter().collect();
    assert_eq!(items.len(), 2, "the iterator ends after an error");
    assert!(items[0].is_ok());
    assert!(matches!(items[1], Err(KernelError::Corrupt { index: 1 })));
}

#[test]
fn interleaved_append_and_get_reads_all_entries_accurately() {
    let dir = TestDir::new("log-interleaved");
    let path = log_path(&dir);
    let (mut log, _) = FileLogStorage::open(&path).unwrap();
    let mut expected = Vec::new();
    for i in 0..8u8 {
        let e = entry(i);
        log.append(&e).unwrap();
        expected.push(e);
        // Read earlier entries in reverse order between appends.
        for j in (0..expected.len()).rev() {
            assert_eq!(log.get(j as u64).unwrap(), expected[j]);
        }
    }
    assert_eq!(read_all(&log), expected);
}

#[test]
fn multi_entry_random_order_get_reads_match_appended_entries() {
    let dir = TestDir::new("log-random-get");
    let path = log_path(&dir);
    let (entries, _) = write_log(&path, 10);
    let (log, _) = FileLogStorage::open(&path).unwrap();
    for &idx in &[9usize, 0, 5, 2, 8, 1, 7, 3, 6, 4, 0, 9] {
        assert_eq!(log.get(idx as u64).unwrap(), entries[idx]);
    }
}

#[test]
fn get_detects_prefix_crc_and_truncation_corruption_after_open() {
    let dir = TestDir::new("log-get-corrupt");
    let path = log_path(&dir);
    let (_, starts) = write_log(&path, 3);
    let (log, _) = FileLogStorage::open(&path).unwrap();
    let clean = fs::read(&path).unwrap();

    // Corrupt length prefix of frame 1.
    let mut bad_prefix = clean.clone();
    bad_prefix[usize::try_from(starts[1]).unwrap() + 3] ^= 1;
    fs::write(&path, &bad_prefix).unwrap();
    assert!(matches!(log.get(1), Err(KernelError::Corrupt { index: 1 })));

    // Corrupt CRC32C trailer of frame 0.
    let mut bad_crc = clean.clone();
    bad_crc[usize::try_from(starts[1]).unwrap() - 1] ^= 0x80;
    fs::write(&path, &bad_crc).unwrap();
    assert!(matches!(log.get(0), Err(KernelError::Corrupt { index: 0 })));

    // Truncate inside the last frame (short read at EOF).
    fs::write(&path, &clean[..clean.len() - 2]).unwrap();
    assert!(matches!(log.get(2), Err(KernelError::Corrupt { index: 2 })));
}

#[test]
fn append_batch_writes_exact_length_entry_bytes_and_crc32c_frames() {
    let dir = TestDir::new("log-batch-frames");
    let path = log_path(&dir);
    let (mut log, _) = FileLogStorage::open(&path).unwrap();
    let entries: Vec<_> = (0..5u8).map(entry).collect();
    log.append_batch(&entries).unwrap();
    assert_eq!(log.len(), 5);

    let mut expected = Vec::new();
    for e in &entries {
        let body = e.encode().unwrap();
        expected.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        expected.extend_from_slice(&body);
        expected.extend_from_slice(&crc32c::crc32c(&body).to_be_bytes());
    }
    assert_eq!(fs::read(&path).unwrap(), expected);

    drop(log);
    let (reopened, report) = FileLogStorage::open(&path).unwrap();
    check_clean(&report, expected.len());
    assert_eq!(reopened.len(), 5);
    assert_eq!(read_all(&reopened), entries);
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(&reopened.get(i as u64).unwrap(), e);
    }
}

#[test]
fn open_with_entries_matches_open_and_recovers_torn_tail_and_post_open_corruption() {
    let dir = TestDir::new("log-open-with-entries");
    let path = log_path(&dir);
    let (expected, starts) = write_log(&path, 4);
    let full = fs::read(&path).unwrap();

    // Clean open returns all decoded entries in one pass.
    let (log, report, entries) = FileLogStorage::open_with_entries(&path).unwrap();
    check_clean(&report, full.len());
    assert_eq!(log.len(), 4);
    assert_eq!(entries, expected);
    assert_eq!(read_all(&log), expected);
    drop(log);

    // Torn final frame is moved to a sidecar and only good entries are returned.
    let last_start = usize::try_from(*starts.last().unwrap()).unwrap();
    let torn = &full[..last_start + 7];
    fs::write(&path, torn).unwrap();
    let (log, report, entries) = FileLogStorage::open_with_entries(&path).unwrap();
    let sidecar = check_discard(&dir, &report, last_start, &torn[last_start..]);
    fs::remove_file(sidecar).unwrap();
    assert_eq!(entries, expected[..3]);
    assert_eq!(read_all(&log), expected[..3]);

    // Post-open corruption on disk is still detected by both get and iter.
    let mut damaged = fs::read(&path).unwrap();
    damaged[usize::try_from(starts[1]).unwrap() + 8] ^= 0x01;
    fs::write(&path, &damaged).unwrap();
    assert!(log.get(0).is_ok());
    assert!(matches!(log.get(1), Err(KernelError::Corrupt { index: 1 })));
    let items: Vec<_> = log.iter().collect();
    assert_eq!(items.len(), 2);
    assert!(items[0].is_ok());
    assert!(matches!(items[1], Err(KernelError::Corrupt { index: 1 })));
    drop(log);

    // Middle-frame corruption returns Corrupt without modifying the file or creating a sidecar.
    assert!(matches!(
        FileLogStorage::open_with_entries(&path),
        Err(KernelError::Corrupt { index: 1 })
    ));
    assert_eq!(fs::read(&path).unwrap(), damaged);
    assert!(sidecars(&dir).is_empty());
}
