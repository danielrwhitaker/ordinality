use pqvcs_kernel::error::KernelError;
use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;

use pqvcs_kernel::log::frames::{
    append, append_batch, build_prefix_crcs, combine_prefix_crc, encode_frame, hides_a_frame, open,
    read, read_frame_into, AppendIo, AppendState, Frame, TailRule,
};
#[cfg(unix)]
use pqvcs_kernel::log::frames::{frame_size, read_frame_at_into};
use pqvcs_kernel_test_support::unit_test_dir::TestDir;

fn frame(body: &[u8]) -> Vec<u8> {
    encode_frame(body).unwrap().0
}

/// A `File` wrapper whose write, flush and rollback operations fail on
/// demand. Failures here are simulated operating-system errors, not
/// physical power-loss evidence.
struct FaultFile {
    file: File,
    write_error_after: Option<usize>,
    fail_sync_calls: std::collections::BTreeSet<usize>,
    sync_calls: usize,
    fail_truncate: bool,
}

impl FaultFile {
    fn new(file: File) -> Self {
        Self {
            file,
            write_error_after: None,
            fail_sync_calls: std::collections::BTreeSet::new(),
            sync_calls: 0,
            fail_truncate: false,
        }
    }

    fn injected(message: &'static str) -> io::Error {
        io::Error::other(message)
    }
}

impl AppendIo for FaultFile {
    fn seek_to(&mut self, offset: u64) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(offset)).map(|_| ())
    }

    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        if let Some(keep) = self.write_error_after.take() {
            self.file.write_all(&frame[..keep])?;
            return Err(Self::injected("injected write failure"));
        }
        self.file.write_all(frame)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        self.sync_calls = self.sync_calls.saturating_add(1);
        if self.fail_sync_calls.remove(&self.sync_calls) {
            return Err(Self::injected("injected sync failure"));
        }
        self.file.sync_data()
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        if self.fail_truncate {
            return Err(Self::injected("injected truncation failure"));
        }
        self.file.set_len(len)
    }
}

fn first_frame_file(path: &Path) -> (FaultFile, Vec<Frame>, u64, AppendState) {
    let mut opened = open(path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
    let mut state = AppendState::default();
    append(
        &mut opened.file,
        &mut opened.frames,
        &mut opened.end,
        &mut state,
        b"first",
    )
    .unwrap();
    (
        FaultFile::new(opened.file),
        opened.frames,
        opened.end,
        state,
    )
}

#[test]
fn a_write_failure_with_a_durable_rollback_can_be_retried() {
    let dir = TestDir::new("frames-write-failure");
    let path = dir.path().join("log");
    let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
    let bytes_before = fs::read(&path).unwrap();
    file.write_error_after = Some(5);

    let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), bytes_before);
    assert_eq!(frames.len(), 1);

    append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap();
    let reread = read(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
    assert_eq!(reread.bodies, vec![b"first".to_vec(), b"second".to_vec()]);
}

#[test]
fn a_sync_failure_with_a_durable_rollback_can_be_retried() {
    let dir = TestDir::new("frames-sync-failure");
    let path = dir.path().join("log");
    let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
    let bytes_before = fs::read(&path).unwrap();
    file.fail_sync_calls.insert(1);

    let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), bytes_before);

    append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap();
    assert_eq!(frames.len(), 2);
}

#[test]
fn rollback_truncation_failure_poisons_the_log_until_reopen() {
    let dir = TestDir::new("frames-truncate-failure");
    let path = dir.path().join("log");
    let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
    file.write_error_after = Some(5);
    file.fail_truncate = true;

    let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
    assert!(
        matches!(err, KernelError::AppendRollbackUncertain { .. }),
        "{err:?}"
    );
    assert_eq!(frames.len(), 1);
    let with_tail = fs::read(&path).unwrap();
    assert!(
        with_tail.len() > end as usize,
        "the simulated truncation failed"
    );

    let err = append(&mut file, &mut frames, &mut end, &mut state, b"third").unwrap_err();
    assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");
    assert_eq!(
        fs::read(&path).unwrap(),
        with_tail,
        "a poisoned log must not write"
    );

    drop(file);
    let reopened = open(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
    assert_eq!(reopened.bodies, vec![b"first".to_vec()]);
    assert!(reopened.report.discarded_tail_bytes > 0);
    assert!(reopened.report.sidecar.is_some());
}

#[test]
fn rollback_sync_failure_poisons_even_when_the_prefix_is_visible() {
    let dir = TestDir::new("frames-rollback-sync-failure");
    let path = dir.path().join("log");
    let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
    let clean = fs::read(&path).unwrap();
    file.write_error_after = Some(5);
    file.fail_sync_calls.insert(1);

    let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
    assert!(
        matches!(err, KernelError::AppendRollbackUncertain { .. }),
        "{err:?}"
    );
    assert_eq!(
        fs::read(&path).unwrap(),
        clean,
        "truncation itself succeeded"
    );
    let err = append(&mut file, &mut frames, &mut end, &mut state, b"third").unwrap_err();
    assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");
}

#[test]
fn a_complete_frame_left_by_failed_rollback_is_replayed_on_reopen() {
    let dir = TestDir::new("frames-complete-uncertain");
    let path = dir.path().join("log");
    let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
    file.fail_sync_calls.insert(1);
    file.fail_truncate = true;

    let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
    assert!(
        matches!(err, KernelError::AppendRollbackUncertain { .. }),
        "{err:?}"
    );
    let err = append(&mut file, &mut frames, &mut end, &mut state, b"other").unwrap_err();
    assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");

    drop(file);
    let reopened = open(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
    assert_eq!(
        reopened.bodies,
        vec![b"first".to_vec(), b"second".to_vec()],
        "a complete valid frame is indistinguishable from an acknowledged one"
    );
    assert_eq!(reopened.report.discarded_tail_bytes, 0);
}

#[test]
fn sync_and_rollback_sync_failures_are_reported_with_both_causes() {
    let dir = TestDir::new("frames-two-sync-failures");
    let path = dir.path().join("log");
    let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
    file.fail_sync_calls.insert(1);
    file.fail_sync_calls.insert(2);

    let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
    match err {
        KernelError::AppendRollbackUncertain { source, rollback } => {
            assert_eq!(source.to_string(), "injected sync failure");
            assert_eq!(rollback.to_string(), "injected sync failure");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn hidden_frames_are_found_at_any_offset() {
    let good = frame(b"abc");
    assert!(hides_a_frame(&good, b""));
    for junk in [0usize, 1, 5, 17] {
        let mut tail = vec![0xa5; junk];
        tail.extend_from_slice(&good);
        tail.extend_from_slice(&[0x11; 3]);
        assert!(hides_a_frame(&tail, b""), "{junk}");
    }
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(!hides_a_frame(&bad, b""));
    // A cut-off frame and zeros hide nothing; an empty body doesn't count.
    assert!(!hides_a_frame(&good[..good.len() - 1], b""));
    assert!(!hides_a_frame(&[0; 100], b""));
    assert!(!hides_a_frame(&frame(b""), b""));
    assert!(!hides_a_frame(&[], b""));
}

#[test]
fn hides_a_frame_filters_by_body_prefix() {
    let prefix = b"pqvcs/storedrecord/v1\0";
    let matching = frame(b"pqvcs/storedrecord/v1\0payload");
    let non_matching = frame(b"pqvcs/other/v1\0payload");

    assert!(hides_a_frame(&matching, prefix));
    assert!(!hides_a_frame(&non_matching, prefix));
    assert!(hides_a_frame(&non_matching, b""));

    // A frame shorter than body_prefix is ignored when body_prefix is non-empty.
    let short = frame(b"pqvcs/");
    assert!(!hides_a_frame(&short, prefix));
    assert!(hides_a_frame(&short, b""));

    // Matching frame preceded by non-matching frames and junk is still found.
    let mut tail = vec![0x5a; 13];
    tail.extend_from_slice(&non_matching);
    tail.extend_from_slice(&[0xff; 7]);
    tail.extend_from_slice(&matching);
    assert!(hides_a_frame(&tail, prefix));
}

#[test]
fn hides_a_frame_prefix_crc_fallback_matches_direct_crc32c() {
    let prefix = b"TAG:";
    // Construct a tail where many overlapping candidates match `prefix` and
    // cumulative hashed bytes quickly exceed `tail.len()`, forcing the lazy
    // prefix-CRC fallback path.
    let mut chunk = Vec::new();
    chunk.extend_from_slice(&64u32.to_be_bytes());
    chunk.extend_from_slice(prefix);
    chunk.extend_from_slice(&[0x33; 4]);

    let mut tail = Vec::new();
    for _ in 0..64 {
        tail.extend_from_slice(&chunk);
    }
    assert!(!hides_a_frame(&tail, prefix));

    // Verify prefix-CRC table and combine_prefix_crc match both direct crc32c
    // and crc32c::crc32c_combine across arbitrary spans.
    let table = build_prefix_crcs(&tail);
    for start in (0..tail.len()).step_by(37) {
        for len in [1usize, 4, 15, 64, 127] {
            if let Some(end) = start.checked_add(len).filter(|&e| e <= tail.len()) {
                let direct = crc32c::crc32c(&tail[start..end]);
                let combined = combine_prefix_crc(table[start], direct, len);
                assert_eq!(combined, table[end], "span {start}..{end}");
                assert_eq!(
                    combined,
                    crc32c::crc32c_combine(table[start], direct, len),
                    "combine parity span {start}..{end}"
                );
                assert_ne!(
                    combine_prefix_crc(table[start], direct ^ 1, len),
                    table[end],
                    "flipped CRC span {start}..{end}"
                );
            }
        }
    }

    // Place a valid hidden frame near the very end (after fallback has triggered).
    let hidden = frame(b"TAG:hidden-late-payload");
    let mut with_hidden = tail.clone();
    with_hidden.extend_from_slice(&hidden);
    with_hidden.extend_from_slice(&[0x99; 5]);
    assert!(hides_a_frame(&with_hidden, prefix));
    assert!(hides_a_frame(&with_hidden, b""));

    // Flipping one bit in the hidden frame's CRC makes it undetectable again.
    let mut corrupted = with_hidden;
    let crc_pos = corrupted.len() - 5 - 1;
    corrupted[crc_pos] ^= 0x01;
    assert!(!hides_a_frame(&corrupted, prefix));
}

#[test]
fn hides_a_frame_handles_64kib_adversarial_repeating_tail() {
    let tail_len = 64 * 1024 + 8;
    let mut repeating = Vec::with_capacity(tail_len);
    let pattern = [0x00u8, 0x00, 0x7f, 0xff, 0xaa, 0xbb];
    while repeating.len() < tail_len {
        let take = (tail_len - repeating.len()).min(pattern.len());
        repeating.extend_from_slice(&pattern[..take]);
    }
    assert!(!hides_a_frame(&repeating, b""));
    assert!(!hides_a_frame(&repeating, b"pqvcs/storedrecord/v1\0"));

    // Embedding a valid frame near the end of the 64 KiB repeating tail is still caught.
    let hidden = frame(b"pqvcs/storedrecord/v1\0valid-body");
    let insert_at = repeating.len() - hidden.len() - 3;
    repeating[insert_at..insert_at + hidden.len()].copy_from_slice(&hidden);
    assert!(hides_a_frame(&repeating, b""));
    assert!(hides_a_frame(&repeating, b"pqvcs/storedrecord/v1\0"));
}

#[test]
fn append_batch_writes_all_frames_with_one_sync_and_exact_wire_format() {
    let dir = TestDir::new("frames-batch-ok");
    let path = dir.path().join("log");
    let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
    let expected_before = fs::read(&path).unwrap();

    let batch = [
        b"second".as_slice(),
        b"third".as_slice(),
        b"fourth".as_slice(),
    ];
    append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap();

    assert_eq!(file.sync_calls, 1, "one sync_data for the whole batch");
    assert_eq!(frames.len(), 4);

    let mut expected = expected_before;
    for body in batch {
        expected.extend_from_slice(&frame(body));
    }
    assert_eq!(fs::read(&path).unwrap(), expected);
    assert_eq!(end, expected.len() as u64);

    let reread = read(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
    assert_eq!(
        reread.bodies,
        vec![
            b"first".to_vec(),
            b"second".to_vec(),
            b"third".to_vec(),
            b"fourth".to_vec(),
        ]
    );
}

#[test]
fn append_batch_write_failure_truncates_entire_batch_and_allows_retry() {
    let dir = TestDir::new("frames-batch-write-fail");
    let path = dir.path().join("log");
    let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
    let bytes_before = fs::read(&path).unwrap();
    let end_before = end;
    // Cut partway through the second frame of the batch.
    file.write_error_after = Some(frame(b"second").len() + 3);

    let batch = [b"second".as_slice(), b"third".as_slice()];
    let err = append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), bytes_before);
    assert_eq!(frames.len(), 1);
    assert_eq!(end, end_before);

    append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap();
    let reread = read(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
    assert_eq!(
        reread.bodies,
        vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
    );
}

#[test]
fn append_batch_sync_failure_truncates_entire_batch_and_allows_retry() {
    let dir = TestDir::new("frames-batch-sync-fail");
    let path = dir.path().join("log");
    let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
    let bytes_before = fs::read(&path).unwrap();
    let end_before = end;
    file.fail_sync_calls.insert(1);

    let batch = [b"second".as_slice(), b"third".as_slice()];
    let err = append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), bytes_before);
    assert_eq!(frames.len(), 1);
    assert_eq!(end, end_before);

    append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap();
    assert_eq!(frames.len(), 3);
    let reread = read(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
    assert_eq!(
        reread.bodies,
        vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
    );
}

#[test]
fn append_batch_rollback_truncation_failure_poisons_state() {
    let dir = TestDir::new("frames-batch-truncate-fail");
    let path = dir.path().join("log");
    let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
    let end_before = end;
    file.write_error_after = Some(5);
    file.fail_truncate = true;

    let batch = [b"second".as_slice(), b"third".as_slice()];
    let err = append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap_err();
    assert!(
        matches!(err, KernelError::AppendRollbackUncertain { .. }),
        "{err:?}"
    );
    assert_eq!(frames.len(), 1);
    assert_eq!(end, end_before);
    let with_tail = fs::read(&path).unwrap();
    assert!(with_tail.len() > end as usize);

    let err = append_batch(&mut file, &mut frames, &mut end, &mut state, &[b"fourth"]).unwrap_err();
    assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");
    let err = append(&mut file, &mut frames, &mut end, &mut state, b"fourth").unwrap_err();
    assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), with_tail);

    drop(file);
    let reopened = open(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
    assert_eq!(reopened.bodies, vec![b"first".to_vec()]);
    assert!(reopened.report.discarded_tail_bytes > 0);
    assert!(reopened.report.sidecar.is_some());
}

#[test]
fn append_batch_rollback_sync_failure_poisons_state() {
    let dir = TestDir::new("frames-batch-rollback-sync-fail");
    let path = dir.path().join("log");
    let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
    let clean = fs::read(&path).unwrap();
    file.fail_sync_calls.insert(1);
    file.fail_sync_calls.insert(2);

    let batch = [b"second".as_slice(), b"third".as_slice()];
    let err = append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap_err();
    assert!(
        matches!(err, KernelError::AppendRollbackUncertain { .. }),
        "{err:?}"
    );
    assert_eq!(frames.len(), 1);
    assert_eq!(fs::read(&path).unwrap(), clean);

    let err = append_batch(&mut file, &mut frames, &mut end, &mut state, &[b"fourth"]).unwrap_err();
    assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");
}

#[test]
fn build_prefix_crcs_matches_crc32c_for_all_prefixes() {
    // Empty input.
    assert_eq!(build_prefix_crcs(&[]), vec![0]);

    // Standard Castagnoli check vector ("123456789" -> 0xE3069283).
    let check = b"123456789";
    let check_table = build_prefix_crcs(check);
    assert_eq!(check_table.len(), check.len() + 1);
    for k in 0..=check.len() {
        assert_eq!(check_table[k], crc32c::crc32c(&check[..k]), "prefix {k}");
    }
    assert_eq!(*check_table.last().unwrap(), 0xE306_9283);

    // Every single byte value 0..=255.
    for b in 0u8..=255 {
        let table = build_prefix_crcs(&[b]);
        assert_eq!(table, vec![0, crc32c::crc32c(&[b])], "byte {b:#04x}");
    }

    // All 256 byte values in sequence plus pseudo-random multi-KiB payload.
    let mut data: Vec<u8> = (0u8..=255).collect();
    let mut state: u32 = 0x1234_5678;
    for _ in 0..4096 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        data.push((state >> 24) as u8);
    }
    let table = build_prefix_crcs(&data);
    assert_eq!(table.len(), data.len() + 1);
    for k in (0..=data.len()).step_by(29) {
        assert_eq!(table[k], crc32c::crc32c(&data[..k]), "prefix {k}");
    }
    assert_eq!(*table.last().unwrap(), crc32c::crc32c(&data));
}

#[test]
fn read_frame_into_reuses_buffer_and_validates_errors() {
    let payloads: &[&[u8]] = &[
        b"short",
        b"a significantly longer payload to grow the scratch buffer",
        b"",
        b"tiny",
    ];
    let mut stream = Vec::new();
    for payload in payloads {
        stream.extend_from_slice(&frame(payload));
    }

    let mut reader = stream.as_slice();
    let mut scratch = Vec::new();
    for (idx, expected) in payloads.iter().enumerate() {
        let len = u32::try_from(expected.len()).unwrap();
        let body = read_frame_into(&mut reader, &mut scratch, idx as u64, len).unwrap();
        assert_eq!(body, *expected);
    }
    assert!(reader.is_empty());

    // Short read at EOF.
    let valid = frame(b"hello world");
    let mut short = &valid[..valid.len() - 1];
    assert!(matches!(
        read_frame_into(&mut short, &mut scratch, 4, 11),
        Err(KernelError::Corrupt { index: 4 })
    ));

    // Length prefix mismatch.
    let mut bad_prefix = valid.clone();
    bad_prefix[3] ^= 1;
    assert!(matches!(
        read_frame_into(&mut bad_prefix.as_slice(), &mut scratch, 5, 11),
        Err(KernelError::Corrupt { index: 5 })
    ));

    // CRC32C trailer mismatch.
    let mut bad_crc = valid;
    *bad_crc.last_mut().unwrap() ^= 1;
    assert!(matches!(
        read_frame_into(&mut bad_crc.as_slice(), &mut scratch, 6, 11),
        Err(KernelError::Corrupt { index: 6 })
    ));
}

#[cfg(unix)]
#[test]
fn read_frame_at_into_reads_without_moving_cursor_and_detects_corruption() {
    let dir = TestDir::new("frames-read-at-into");
    let path = dir.path().join("log");
    let mut opened = open(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
    let mut state = AppendState::default();
    let payloads: &[&[u8]] = &[
        b"alpha",
        b"beta-payload-long-enough-to-grow-scratch",
        b"",
        b"gamma-delta",
    ];
    for payload in payloads {
        append(
            &mut opened.file,
            &mut opened.frames,
            &mut opened.end,
            &mut state,
            payload,
        )
        .unwrap();
    }

    // Set cursor to a known position and verify read_frame_at_into leaves it untouched.
    let cursor_before = opened.file.seek(SeekFrom::Start(3)).unwrap();
    let mut scratch = Vec::new();
    for &idx in &[3usize, 0, 2, 1, 3, 0] {
        let f = opened.frames[idx];
        let body =
            read_frame_at_into(&opened.file, &mut scratch, f.offset, idx as u64, f.len).unwrap();
        assert_eq!(body, payloads[idx]);
        assert_eq!(opened.file.stream_position().unwrap(), cursor_before);
    }

    // Short read past EOF returns Corrupt.
    let last = opened.frames[3];
    assert!(matches!(
        read_frame_at_into(&opened.file, &mut scratch, last.offset + 1, 3, last.len),
        Err(KernelError::Corrupt { index: 3 })
    ));

    // Corrupt length prefix of frame 1.
    let mut bytes = fs::read(&path).unwrap();
    let f1 = opened.frames[1];
    bytes[usize::try_from(f1.offset).unwrap() + 3] ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        read_frame_at_into(&opened.file, &mut scratch, f1.offset, 1, f1.len),
        Err(KernelError::Corrupt { index: 1 })
    ));

    // Restore frame 1 and corrupt CRC32C trailer of frame 0.
    bytes[usize::try_from(f1.offset).unwrap() + 3] ^= 1;
    let f0 = opened.frames[0];
    let crc_byte = usize::try_from(f0.offset + frame_size(f0.len) - 1).unwrap();
    bytes[crc_byte] ^= 0x80;
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        read_frame_at_into(&opened.file, &mut scratch, f0.offset, 0, f0.len),
        Err(KernelError::Corrupt { index: 0 })
    ));
    assert_eq!(opened.file.stream_position().unwrap(), cursor_before);
}
