use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::log::frames;
use pqvcs_kernel::log::oplog::{MAX_TAIL, STORED_RECORD_PREFIX};
use pqvcs_kernel::log::{OpLogFile, MAX_OP_RECORD};
use pqvcs_kernel::record::{LocalOperationRecord, StoredRecord};
use std::fs;
use std::fs::File;
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::{KeyId, Profile, SigAlgorithm, Signature, MLDSA87_SIGNATURE_LEN};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::{op_type, Payload, SignedHeader};
use pqvcs_kernel_test_support::unit_test_dir::TestDir;

/// A Stored_Record of a strict-profile operation with fixed signature
/// bytes; nothing here checks signatures.
fn record(i: u8) -> StoredRecord {
    let payload = Payload {
        header: SignedHeader {
            profile: Profile::Strict,
            alg: SigAlgorithm::MlDsa87,
            component_key_ids: vec![KeyId([i; 48])],
        },
        record: LocalOperationRecord {
            operation_type: op_type::SNAPSHOT,
            repository: vec![7; 16],
            signer: KeyId([i; 48]),
            delegation: None,
            agent_run: None,
            previous: vec![i; 48],
            inputs: vec![ObjectId::of_encoded(HashAlgorithm::Sha384, &[i])],
            outputs: vec![ObjectId::of_encoded(HashAlgorithm::Sha384, &[i, 1])],
            client_time: u64::from(i),
        },
    };
    StoredRecord {
        payload: payload.encode().unwrap(),
        signature: Signature::new(SigAlgorithm::MlDsa87, vec![i; MLDSA87_SIGNATURE_LEN]),
    }
}

fn log_path(dir: &TestDir) -> PathBuf {
    dir.path().join("oplog")
}

#[cfg(unix)]
#[test]
fn oplog_open_and_read_refuse_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("oplog-symlink");
    let path = log_path(&dir);
    let target = dir.path().join("regular-log");
    write_log(&target, 1);
    let before = fs::read(&target).unwrap();
    symlink(&target, &path).unwrap();
    assert!(matches!(OpLogFile::open(&path), Err(KernelError::Io(_))));
    assert!(matches!(
        OpLogFile::open_read_only(&path),
        Err(KernelError::Io(_))
    ));
    assert_eq!(fs::read(&target).unwrap(), before);
}

/// Writes `n` records and returns them with each frame's start offset.
fn write_log(path: &Path, n: u8) -> (Vec<StoredRecord>, Vec<usize>) {
    let (mut log, report) = OpLogFile::open(path).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    let mut starts = Vec::new();
    let records: Vec<_> = (0..n).map(record).collect();
    for r in &records {
        starts.push(log.end as usize);
        log.append(r).unwrap();
    }
    assert_eq!(log.read_all().unwrap(), records);
    (records, starts)
}

fn sidecars(dir: &TestDir) -> Vec<PathBuf> {
    fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("oplog.discarded-")
        })
        .collect()
}

fn corrupt_at(path: &Path) -> u64 {
    match OpLogFile::open(path) {
        Err(KernelError::Corrupt { index }) => index,
        other => panic!("expected corruption, got {:?}", other.map(|(l, _)| l)),
    }
}

#[test]
fn open_with_operations_returns_matching_records_and_decoded_operations() {
    let dir = TestDir::new("oplog-decoded-operations");
    let path = log_path(&dir);
    let (records, _) = write_log(&path, 4);

    let (log, report, operations) = OpLogFile::open_with_operations(&path).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    assert_eq!(log.len(), records.len());
    assert_eq!(log.read_all().unwrap(), records);
    assert_eq!(operations.len(), records.len());
    for (i, (stored, operation)) in records.iter().zip(&operations).enumerate() {
        assert_eq!(log.get(i).unwrap(), *stored);
        assert_eq!(log.get_operation(i).unwrap(), *operation);
        assert_eq!(
            *operation,
            stored
                .decode_signed_payload::<LocalOperationRecord>()
                .unwrap()
                .record
        );
    }

    let (log, report, read_operations) = OpLogFile::open_read_only_with_operations(&path).unwrap();
    assert_eq!(report.unrecovered_tail_bytes, 0);
    assert_eq!(log.len(), records.len());
    assert_eq!(log.read_all().unwrap(), records);
    assert_eq!(read_operations, operations);
    for (i, (stored, operation)) in records.iter().zip(&read_operations).enumerate() {
        assert_eq!(log.get(i).unwrap(), *stored);
        assert_eq!(log.get_operation(i).unwrap(), *operation);
    }
}

#[test]
fn on_demand_reads_work_for_writable_read_only_and_after_append() {
    let dir = TestDir::new("oplog-on-demand");
    let path = log_path(&dir);
    let (mut records, _) = write_log(&path, 3);

    let (mut rw, _) = OpLogFile::open(&path).unwrap();
    let (ro, _) = OpLogFile::open_read_only(&path).unwrap();
    assert_eq!(rw.len(), 3);
    assert_eq!(ro.len(), 3);
    for (i, expected) in records.iter().enumerate() {
        assert_eq!(rw.get(i).unwrap(), *expected);
        assert_eq!(ro.get(i).unwrap(), *expected);
        assert_eq!(
            rw.get_operation(i).unwrap(),
            expected
                .decode_signed_payload::<LocalOperationRecord>()
                .unwrap()
                .record
        );
        assert_eq!(ro.get_operation(i).unwrap(), rw.get_operation(i).unwrap());
    }
    assert!(matches!(rw.get(3), Err(KernelError::InvalidParams(_))));
    assert!(matches!(ro.get(3), Err(KernelError::InvalidParams(_))));

    let appended = record(9);
    rw.append(&appended).unwrap();
    records.push(appended.clone());
    assert_eq!(rw.len(), 4);
    assert_eq!(rw.get(3).unwrap(), appended);
    assert_eq!(
        rw.get_operation(3).unwrap(),
        appended
            .decode_signed_payload::<LocalOperationRecord>()
            .unwrap()
            .record
    );
    assert_eq!(rw.read_all().unwrap(), records);
}

#[test]
fn scan_read_only_prefix_decoded_returns_entries_and_corruption_boundary() {
    let dir = TestDir::new("oplog-prefix-decoded");
    let path = log_path(&dir);
    let (records, starts) = write_log(&path, 4);

    let clean = OpLogFile::scan_read_only_prefix_decoded(&path).unwrap();
    assert_eq!(clean.corruption(), None);
    assert_eq!(clean.entries().len(), 4);
    for (entry, stored) in clean.entries().iter().zip(&records) {
        assert_eq!(entry.signed.payload, stored.payload);
        assert_eq!(entry.signed.signature, stored.signature);
        assert_eq!(
            entry.payload,
            stored
                .decode_signed_payload::<LocalOperationRecord>()
                .unwrap()
        );
    }

    // Corrupt frame 2 and verify prefix stops at index 2.
    let mut bad = fs::read(&path).unwrap();
    bad[starts[2] + 10] ^= 0x10;
    fs::write(&path, &bad).unwrap();
    let prefix = OpLogFile::scan_read_only_prefix_decoded(&path).unwrap();
    assert_eq!(prefix.corruption(), Some(2));
    assert_eq!(prefix.valid_prefix_bytes(), starts[2] as u64);
    assert_eq!(prefix.entries().len(), 2);
    for (entry, stored) in prefix.entries().iter().zip(&records[..2]) {
        assert_eq!(entry.signed.payload, stored.payload);
        assert_eq!(entry.signed.signature, stored.signature);
    }
}

#[test]
fn reopen_returns_the_records_in_order() {
    let dir = TestDir::new("oplog-reopen");
    let path = log_path(&dir);
    let (records, _) = write_log(&path, 5);
    let (log, report) = OpLogFile::open(&path).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    assert_eq!(log.read_all().unwrap(), records);
    // Frames are M1's: length, Stored_Record bytes, CRC32C.
    let mut expected = Vec::new();
    for r in &records {
        let body = r.encode().unwrap();
        expected.extend_from_slice(&(body.len() as u32).to_be_bytes());
        expected.extend_from_slice(&body);
        expected.extend_from_slice(&crc32c::crc32c(&body).to_be_bytes());
    }
    assert_eq!(fs::read(&path).unwrap(), expected);
}

#[test]
fn a_torn_tail_goes_to_a_named_sidecar() {
    let dir = TestDir::new("oplog-torn");
    let path = log_path(&dir);
    let (records, starts) = write_log(&path, 3);
    let full = fs::read(&path).unwrap();
    let last = starts[2];
    for kept in [1, 4, 9, 100, full.len() - last - 1] {
        fs::write(&path, &full[..last + kept]).unwrap();
        let (log, report) = OpLogFile::open(&path).unwrap();
        assert_eq!(log.read_all().unwrap(), &records[..2]);
        assert_eq!(report.discarded_tail_bytes, kept as u64);
        assert_eq!(report.discarded_tail_offset, last as u64);
        let sidecar = report.sidecar.unwrap();
        let name = sidecar.file_name().unwrap().to_string_lossy().into_owned();
        let (ms, at) = name
            .strip_prefix("oplog.discarded-")
            .unwrap()
            .split_once('-')
            .unwrap();
        assert!(ms.parse::<u64>().unwrap() > 1_600_000_000_000);
        assert_eq!(at.parse::<usize>().unwrap(), last);
        assert_eq!(fs::read(&sidecar).unwrap(), &full[last..last + kept]);
        assert_eq!(fs::read(&path).unwrap(), &full[..last]);
        fs::remove_file(sidecar).unwrap();
    }
}

#[test]
fn a_zero_filled_tail_up_to_one_frame_goes_to_a_sidecar() {
    for zeros in [1usize, 8, 4096, MAX_TAIL as usize] {
        let dir = TestDir::new("oplog-zeros");
        let path = log_path(&dir);
        let (records, _) = write_log(&path, 2);
        let clean = fs::read(&path).unwrap();
        let mut bytes = clean.clone();
        bytes.resize(clean.len() + zeros, 0);
        fs::write(&path, &bytes).unwrap();
        let (log, report) = OpLogFile::open(&path).unwrap();
        assert_eq!(log.read_all().unwrap(), records);
        assert_eq!(report.discarded_tail_bytes, zeros as u64);
        assert_eq!(fs::read(report.sidecar.unwrap()).unwrap(), vec![0; zeros]);
        assert_eq!(fs::read(&path).unwrap(), clean);
    }
}

#[test]
fn a_tail_longer_than_one_frame_is_corrupt_and_changes_nothing() {
    for tail in [vec![0u8; MAX_TAIL as usize + 1], vec![0xab; 70_000]] {
        let dir = TestDir::new("oplog-long-tail");
        let path = log_path(&dir);
        write_log(&path, 2);
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(&tail);
        fs::write(&path, &bytes).unwrap();
        assert_eq!(corrupt_at(&path), 2);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(sidecars(&dir).is_empty());
    }
}

#[test]
fn a_bad_middle_frame_is_reported_at_its_position() {
    let dir = TestDir::new("oplog-middle");
    let path = log_path(&dir);
    let (_, starts) = write_log(&path, 4);
    let full = fs::read(&path).unwrap();
    for at in (starts[1] + 4..starts[2]).step_by(97) {
        let mut bad = full.clone();
        bad[at] ^= 0x10;
        fs::write(&path, &bad).unwrap();
        assert_eq!(corrupt_at(&path), 1, "byte {at}");
        assert_eq!(fs::read(&path).unwrap(), bad);
        assert!(sidecars(&dir).is_empty());
    }
}

#[test]
fn a_damaged_middle_length_prefix_is_reported_not_cut_off() {
    for prefix in [u32::MAX, 0x7fff_0000, 0x0000_ffff, 1] {
        let dir = TestDir::new("oplog-prefix");
        let path = log_path(&dir);
        let (_, starts) = write_log(&path, 4);
        let mut bad = fs::read(&path).unwrap();
        bad[starts[1]..starts[1] + 4].copy_from_slice(&prefix.to_be_bytes());
        fs::write(&path, &bad).unwrap();
        assert_eq!(corrupt_at(&path), 1, "prefix {prefix:#x}");
        assert_eq!(fs::read(&path).unwrap(), bad);
        assert!(sidecars(&dir).is_empty());
    }
}

#[test]
fn a_good_crc_frame_that_is_not_an_operation_is_corrupt() {
    let dir = TestDir::new("oplog-not-op");
    let path = log_path(&dir);
    write_log(&path, 1);
    let mut bytes = fs::read(&path).unwrap();
    // A Stored_Record whose payload is not a localop.
    let other = StoredRecord {
        payload: b"pqvcs/delegation/v1\0".to_vec(),
        signature: Signature::new(SigAlgorithm::MlDsa87, vec![1]),
    }
    .encode()
    .unwrap();
    bytes.extend_from_slice(&(other.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&other);
    bytes.extend_from_slice(&crc32c::crc32c(&other).to_be_bytes());
    fs::write(&path, &bytes).unwrap();
    assert_eq!(corrupt_at(&path), 1);
    // Followed by zeros it is still corrupt: the zero tail hides nothing,
    // but the frame itself has a valid CRC.
    bytes.extend_from_slice(&[0; 64]);
    fs::write(&path, &bytes).unwrap();
    assert_eq!(corrupt_at(&path), 1);
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn failing_to_write_the_sidecar_leaves_the_log_unchanged() {
    let dir = TestDir::new("oplog-sidecar-fails");
    // The log's name fits the 255-byte limit; the sidecar's doesn't.
    let path = dir.path().join("o".repeat(240));
    write_log(&path, 2);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0xab; 20]);
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(OpLogFile::open(&path), Err(KernelError::Io(_))));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn oversized_and_foreign_appends_are_refused() {
    let dir = TestDir::new("oplog-big");
    let path = log_path(&dir);
    let (mut log, _) = OpLogFile::open(&path).unwrap();
    log.append(&record(1)).unwrap();
    let before = fs::read(&path).unwrap();
    let mut big = record(2);
    let room = MAX_OP_RECORD - big.encode().unwrap().len();
    big.signature = Signature::new(SigAlgorithm::MlDsa87, vec![0; MLDSA87_SIGNATURE_LEN + room]);
    assert_eq!(big.encode().unwrap().len(), MAX_OP_RECORD);
    let mut bigger = big.clone();
    bigger.signature = Signature::new(
        SigAlgorithm::MlDsa87,
        vec![0; MLDSA87_SIGNATURE_LEN + room + 1],
    );
    assert!(matches!(
        log.append(&bigger),
        Err(KernelError::InvalidParams(_))
    ));
    let mut wrong_alg = record(3);
    wrong_alg.signature = Signature::new(SigAlgorithm::InterimMlDsa87EcdsaP384, vec![1]);
    assert!(matches!(
        log.append(&wrong_alg),
        Err(KernelError::InvalidParams(_))
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(log.len(), 1);
    // A record of exactly 64 KiB is accepted and read back.
    log.append(&big).unwrap();
    drop(log);
    let (log, _) = OpLogFile::open(&path).unwrap();
    assert_eq!(log.read_all().unwrap(), [record(1), big]);
}

fn corrupt_read_only_at(path: &Path) -> u64 {
    match OpLogFile::open_read_only(path) {
        Err(KernelError::Corrupt { index }) => index,
        other => panic!("expected corruption, got {:?}", other.map(|(l, _)| l)),
    }
}

#[test]
fn read_only_open_returns_the_records_of_a_clean_log() {
    let dir = TestDir::new("oplog-ro-clean");
    let path = log_path(&dir);
    let (records, _) = write_log(&path, 3);
    let len = fs::metadata(&path).unwrap().len();
    let (log, report) = OpLogFile::open_read_only(&path).unwrap();
    assert_eq!(log.read_all().unwrap(), records);
    assert_eq!(report.unrecovered_tail_bytes, 0);
    assert_eq!(report.unrecovered_tail_offset, len);
}

#[test]
fn read_only_open_leaves_a_torn_tail_in_place() {
    let dir = TestDir::new("oplog-ro-torn");
    let path = log_path(&dir);
    let (records, starts) = write_log(&path, 3);
    let full = fs::read(&path).unwrap();
    let last = starts[2];
    for kept in [1, 9, full.len() - last - 1] {
        let torn = &full[..last + kept];
        fs::write(&path, torn).unwrap();
        let (log, report) = OpLogFile::open_read_only(&path).unwrap();
        assert_eq!(log.read_all().unwrap(), &records[..2]);
        assert_eq!(report.unrecovered_tail_bytes, kept as u64);
        assert_eq!(report.unrecovered_tail_offset, last as u64);
        assert_eq!(fs::read(&path).unwrap(), torn);
        assert!(sidecars(&dir).is_empty());
    }
    // The next writer recovers it as before.
    let (log, report) = OpLogFile::open(&path).unwrap();
    assert_eq!(log.read_all().unwrap(), &records[..2]);
    assert!(report.sidecar.is_some());
}

#[test]
fn read_only_open_refuses_what_open_refuses_and_changes_nothing() {
    let dir = TestDir::new("oplog-ro-corrupt");
    let path = log_path(&dir);
    let (_, starts) = write_log(&path, 3);
    let clean = fs::read(&path).unwrap();
    let mut long_tail = clean.clone();
    long_tail.resize(clean.len() + MAX_TAIL as usize + 1, 0);
    let mut bad_middle = clean.clone();
    bad_middle[starts[1] + 10] ^= 0x10;
    for (bytes, index) in [(long_tail, 3), (bad_middle, 1)] {
        fs::write(&path, &bytes).unwrap();
        assert_eq!(corrupt_read_only_at(&path), index);
        assert_eq!(corrupt_at(&path), index);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(sidecars(&dir).is_empty());
    }
}

#[test]
fn read_only_open_of_a_missing_log_creates_nothing() {
    let dir = TestDir::new("oplog-ro-missing");
    let path = log_path(&dir);
    assert!(matches!(
        OpLogFile::open_read_only(&path),
        Err(KernelError::Io(_))
    ));
    assert!(!path.exists());
}

#[test]
fn read_only_open_works_on_a_read_only_file_and_refuses_appends() {
    let dir = TestDir::new("oplog-ro-file");
    let path = log_path(&dir);
    let (records, _) = write_log(&path, 2);
    let before = fs::read(&path).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&path, perms.clone()).unwrap();
    let (mut log, _) = OpLogFile::open_read_only(&path).unwrap();
    assert_eq!(log.read_all().unwrap(), records);
    assert!(matches!(
        log.append(&record(9)),
        Err(KernelError::InvalidParams(_))
    ));
    assert_eq!(log.read_all().unwrap(), records);
    drop(log);
    assert_eq!(fs::read(&path).unwrap(), before);
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(&path, perms).unwrap();
}

#[test]
fn append_batch_round_trips_and_validates_all_records_before_writing() {
    let dir = TestDir::new("oplog-batch-roundtrip");
    let path = log_path(&dir);
    let (mut log, _) = OpLogFile::open(&path).unwrap();
    let batch = vec![record(1), record(2)];
    log.append_batch(&batch).unwrap();
    assert_eq!(log.read_all().unwrap(), batch);
    let after_first = fs::read(&path).unwrap();

    // A batch whose second record is invalid leaves file and memory untouched.
    let mut bad = record(4);
    bad.signature = Signature::new(SigAlgorithm::InterimMlDsa87EcdsaP384, vec![1]);
    assert!(matches!(
        log.append_batch(&[record(3), bad]),
        Err(KernelError::InvalidParams(_))
    ));
    assert_eq!(log.read_all().unwrap(), batch);
    assert_eq!(fs::read(&path).unwrap(), after_first);
    drop(log);

    // Reopen reads both frames in order.
    let (reopened, report) = OpLogFile::open(&path).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    assert_eq!(reopened.read_all().unwrap(), batch);

    // Read-only log refuses append_batch.
    let (mut ro, _) = OpLogFile::open_read_only(&path).unwrap();
    assert!(matches!(
        ro.append_batch(&[record(5)]),
        Err(KernelError::InvalidParams(_))
    ));
    assert_eq!(fs::read(&path).unwrap(), after_first);
}

#[test]
fn append_batch_torn_tail_recovery_handles_partial_multi_frame_writes() {
    let dir = TestDir::new("oplog-batch-torn");
    let path = log_path(&dir);
    let (mut log, _) = OpLogFile::open(&path).unwrap();
    let r0 = record(0);
    let r1 = record(1);
    let r2 = record(2);
    log.append(&r0).unwrap();
    let start_r1 = log.end as usize;
    log.append_batch(&[r1.clone(), r2.clone()]).unwrap();
    let full = fs::read(&path).unwrap();
    let r1_frame_len = 4 + r1.encode().unwrap().len() + 4;
    let start_r2 = start_r1 + r1_frame_len;
    drop(log);

    // 1. Partial write truncated inside frame 1 (r1): recovers r0 only.
    let cut_in_r1 = start_r1 + 25;
    fs::write(&path, &full[..cut_in_r1]).unwrap();
    let (recovered, report) = OpLogFile::open(&path).unwrap();
    assert_eq!(recovered.read_all().unwrap(), std::slice::from_ref(&r0));
    assert_eq!(report.discarded_tail_bytes, 25);
    assert_eq!(report.discarded_tail_offset, start_r1 as u64);
    let sidecar = report.sidecar.unwrap();
    assert_eq!(fs::read(&sidecar).unwrap(), &full[start_r1..cut_in_r1]);
    fs::remove_file(sidecar).unwrap();
    drop(recovered);

    // 2. Complete frame 1 (r1) + partial frame 2 (r2): keeps [r0, r1], discards torn r2.
    let cut_in_r2 = start_r2 + 37;
    fs::write(&path, &full[..cut_in_r2]).unwrap();
    let (recovered, report) = OpLogFile::open(&path).unwrap();
    assert_eq!(recovered.read_all().unwrap(), &[r0, r1]);
    assert_eq!(report.discarded_tail_bytes, 37);
    assert_eq!(report.discarded_tail_offset, start_r2 as u64);
    let sidecar = report.sidecar.unwrap();
    assert_eq!(fs::read(&sidecar).unwrap(), &full[start_r2..cut_in_r2]);
    fs::remove_file(sidecar).unwrap();
}

#[test]
fn append_batch_rolls_back_on_write_and_sync_failure() {
    use std::io::{self, Seek, SeekFrom, Write};

    struct FaultIo {
        file: File,
        fail_write_after: Option<usize>,
        fail_sync_once: bool,
        fail_truncate: bool,
    }

    impl frames::AppendIo for FaultIo {
        fn seek_to(&mut self, offset: u64) -> io::Result<()> {
            self.file.seek(SeekFrom::Start(offset)).map(|_| ())
        }

        fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
            if let Some(keep) = self.fail_write_after.take() {
                self.file.write_all(&frame[..keep])?;
                return Err(io::Error::other("injected write failure"));
            }
            self.file.write_all(frame)
        }

        fn sync_data(&mut self) -> io::Result<()> {
            if self.fail_sync_once {
                self.fail_sync_once = false;
                return Err(io::Error::other("injected sync failure"));
            }
            self.file.sync_data()
        }

        fn truncate(&mut self, len: u64) -> io::Result<()> {
            if self.fail_truncate {
                return Err(io::Error::other("injected truncate failure"));
            }
            self.file.set_len(len)
        }
    }

    let dir = TestDir::new("oplog-batch-fault");
    let path = log_path(&dir);
    let (mut log, _) = OpLogFile::open(&path).unwrap();
    log.append(&record(0)).unwrap();
    let baseline_end = log.end;
    let baseline_bytes = fs::read(&path).unwrap();

    // 1. Write failure after partial bytes rolls back to baseline_end.
    let file = log.file.take().unwrap();
    let mut fault = FaultIo {
        file,
        fail_write_after: Some(64),
        fail_sync_once: false,
        fail_truncate: false,
    };
    let err = log
        .append_batch_with_io(&mut fault, &[record(1), record(2)])
        .unwrap_err();
    assert!(matches!(err, KernelError::Io(_)));
    assert_eq!(log.end, baseline_end);
    assert_eq!(log.read_all().unwrap(), &[record(0)]);
    assert_eq!(fs::read(&path).unwrap(), baseline_bytes);

    // 2. Sync failure after full write rolls back to baseline_end.
    fault.fail_sync_once = true;
    let err = log
        .append_batch_with_io(&mut fault, &[record(1), record(2)])
        .unwrap_err();
    assert!(matches!(err, KernelError::Io(_)));
    assert_eq!(log.end, baseline_end);
    assert_eq!(log.read_all().unwrap(), &[record(0)]);
    assert_eq!(fs::read(&path).unwrap(), baseline_bytes);

    // 3. Subsequent clean batch succeeds after durable rollback.
    log.append_batch_with_io(&mut fault, &[record(1), record(2)])
        .unwrap();
    assert_eq!(log.read_all().unwrap(), &[record(0), record(1), record(2)]);

    // 4. Rollback failure poisons append_state.
    let pre_poison_records = log.read_all().unwrap();
    fault.fail_sync_once = true;
    fault.fail_truncate = true;
    let err = log
        .append_batch_with_io(&mut fault, &[record(3), record(4)])
        .unwrap_err();
    assert!(matches!(err, KernelError::AppendRollbackUncertain { .. }));
    assert_eq!(log.read_all().unwrap(), pre_poison_records);
    let err = log
        .append_batch_with_io(&mut fault, &[record(5)])
        .unwrap_err();
    assert!(matches!(err, KernelError::AppendStateUncertain));
    log.file = Some(fault.file);
}

#[test]
fn stored_record_prefix_matches_canonical_domain_tag() {
    let mut expected = pqvcs_kernel::encoding::DomainTag::STORED_RECORD
        .name()
        .as_bytes()
        .to_vec();
    expected.push(0);
    assert_eq!(STORED_RECORD_PREFIX, expected.as_slice());
    assert!(record(0)
        .encode()
        .unwrap()
        .starts_with(STORED_RECORD_PREFIX));
}

#[test]
fn read_only_open_handles_64kib_adversarial_repeating_tails_and_detects_hidden_record() {
    let dir = TestDir::new("oplog-adversarial-tail");
    let path = log_path(&dir);
    let (records, _) = write_log(&path, 1);
    let clean = fs::read(&path).unwrap();
    let max_tail = usize::try_from(MAX_TAIL).unwrap();

    // 1. 64 KiB repeating tail without STORED_RECORD tag is accepted as unrecovered tail.
    let mut rep_tail = Vec::with_capacity(max_tail);
    rep_tail.extend_from_slice(&u32::MAX.to_be_bytes());
    let pattern = [0x00u8, 0x00, 0x7f, 0xff, 0xaa, 0xbb];
    while rep_tail.len() < max_tail {
        let take = (max_tail - rep_tail.len()).min(pattern.len());
        rep_tail.extend_from_slice(&pattern[..take]);
    }
    let mut bytes = clean.clone();
    bytes.extend_from_slice(&rep_tail);
    fs::write(&path, &bytes).unwrap();
    let (log, report) = OpLogFile::open_read_only(&path).unwrap();
    assert_eq!(log.read_all().unwrap(), records);
    assert_eq!(report.unrecovered_tail_bytes, MAX_TAIL);

    // 2. 64 KiB tag-repeating tail exercises lazy prefix-CRC fallback and is still accepted.
    let mut tag_chunk = Vec::with_capacity(4 + STORED_RECORD_PREFIX.len());
    tag_chunk.extend_from_slice(&16384u32.to_be_bytes());
    tag_chunk.extend_from_slice(STORED_RECORD_PREFIX);
    let mut tag_tail = Vec::with_capacity(max_tail);
    tag_tail.extend_from_slice(&u32::MAX.to_be_bytes());
    while tag_tail.len() < max_tail {
        let take = (max_tail - tag_tail.len()).min(tag_chunk.len());
        tag_tail.extend_from_slice(&tag_chunk[..take]);
    }
    let mut bytes = clean.clone();
    bytes.extend_from_slice(&tag_tail);
    fs::write(&path, &bytes).unwrap();
    let (log, report) = OpLogFile::open_read_only(&path).unwrap();
    assert_eq!(log.read_all().unwrap(), records);
    assert_eq!(report.unrecovered_tail_bytes, MAX_TAIL);

    // 3. Embedding a real StoredRecord frame near the end of the tag-repeating tail is Corrupt.
    let hidden_body = record(2).encode().unwrap();
    let mut hidden_frame = Vec::with_capacity(hidden_body.len() + 8);
    hidden_frame.extend_from_slice(&(hidden_body.len() as u32).to_be_bytes());
    hidden_frame.extend_from_slice(&hidden_body);
    hidden_frame.extend_from_slice(&crc32c::crc32c(&hidden_body).to_be_bytes());
    let insert_at = tag_tail.len() - hidden_frame.len() - 7;
    tag_tail[insert_at..insert_at + hidden_frame.len()].copy_from_slice(&hidden_frame);
    let mut bytes = clean;
    bytes.extend_from_slice(&tag_tail);
    fs::write(&path, &bytes).unwrap();
    assert_eq!(corrupt_read_only_at(&path), 1);
    assert_eq!(corrupt_at(&path), 1);
}
