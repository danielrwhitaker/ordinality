//! The Operation_Log file (M2 design.md, "Correctness Properties").
//!
//! Runs on Linux and, through `scripts/windows-check.sh`, on Windows: the
//! file is reopened only after every handle to it is dropped, and paths stay
//! short.

use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::strategies;
use pqvcs_kernel_test_support::test_dir;

use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::Signature;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::log::{OpLogFile, MAX_OP_RECORD};
use pqvcs_kernel::record::StoredRecord;
use pqvcs_kernel::KernelError;
use proptest::prelude::*;
use reference::history as spec;
use strategies::stored_operation;
use test_dir::TestDir;

/// The longest tail a reopen moves to a sidecar: one maximum frame.
const MAX_TAIL: usize = spec::MAX_OP_RECORD + spec::FRAME_OVERHEAD;

/// One step of a run of appends and reopens.
#[derive(Debug, Clone)]
enum Step {
    Append(StoredRecord),
    /// An append of a record padded past 64 KiB.
    AppendOversized(StoredRecord),
    Reopen,
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    prop::collection::vec(
        prop_oneof![
            6 => stored_operation().prop_map(Step::Append),
            1 => stored_operation().prop_map(Step::AppendOversized),
            2 => Just(Step::Reopen),
        ],
        1..10,
    )
}

/// What happens to the file after the steps.
#[derive(Debug, Clone)]
enum Ending {
    /// Nothing: a clean reopen.
    Clean,
    /// The first `keep` bytes of one more frame (a torn write).
    Torn(StoredRecord, prop::sample::Index),
    /// Zero bytes, at most one maximum frame.
    Zeros(usize),
    /// A tail longer than one maximum frame: zeros or a repeated byte.
    LongTail(usize, u8),
    /// One byte of an earlier frame (not the last) changed, the length
    /// prefix included.
    Damage(prop::sample::Index, prop::sample::Index, u8),
}

fn ending() -> impl Strategy<Value = Ending> {
    prop_oneof![
        Just(Ending::Clean),
        (stored_operation(), any::<prop::sample::Index>()).prop_map(|(r, i)| Ending::Torn(r, i)),
        (1usize..=MAX_TAIL).prop_map(Ending::Zeros),
        (MAX_TAIL + 1..MAX_TAIL + 4096, any::<u8>()).prop_map(|(n, b)| Ending::LongTail(n, b)),
        (
            any::<prop::sample::Index>(),
            any::<prop::sample::Index>(),
            1u8..=255
        )
            .prop_map(|(f, b, m)| Ending::Damage(f, b, m)),
    ]
}

/// A record whose encoding is longer than 64 KiB.
fn oversized(mut r: StoredRecord) -> StoredRecord {
    let len = r.encode().unwrap().len();
    let mut sig = r.signature.bytes().to_vec();
    sig.resize(sig.len() + MAX_OP_RECORD + 1 - len.min(MAX_OP_RECORD), 0x5a);
    r.signature = Signature::new(r.signature.alg(), sig);
    assert!(r.encode().unwrap().len() > MAX_OP_RECORD);
    r
}

/// The frame the spec gives a record.
fn frame(r: &StoredRecord) -> Vec<u8> {
    spec::frame(&r.encode().unwrap())
}

fn sidecars(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap() != "oplog")
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(100)))]

    // Feature: m2-local-daily-driver, Property 6: Operation log files are durable and never drop bytes
    #[test]
    fn prop_6_operation_log_files_are_durable_and_never_drop_bytes(
        steps in steps(),
        ending in ending(),
    ) {
        let dir = TestDir::new("prop6-oplog");
        let path = dir.path().join("oplog");

        // Appends and reopens return exactly what was appended, in order;
        // an oversized append is refused with the file unchanged.
        let mut model: Vec<StoredRecord> = Vec::new();
        let (mut log, report) = OpLogFile::open(&path).unwrap();
        prop_assert_eq!(report.discarded_tail_bytes, 0);
        for step in &steps {
            match step {
                Step::Append(r) => {
                    log.append(r).unwrap();
                    model.push(r.clone());
                }
                Step::AppendOversized(r) => {
                    let before = fs::read(&path).unwrap();
                    let refused = log.append(&oversized(r.clone()));
                    prop_assert!(matches!(refused, Err(KernelError::InvalidParams(_))));
                    prop_assert_eq!(fs::read(&path).unwrap(), before);
                }
                Step::Reopen => {
                    drop(log);
                    let (reopened, report) = OpLogFile::open(&path).unwrap();
                    prop_assert_eq!(report.discarded_tail_bytes, 0);
                    log = reopened;
                }
            }
            prop_assert_eq!(log.read_all().unwrap(), &model[..]);
        }
        drop(log);

        // The file is exactly the spec's frames.
        let clean: Vec<u8> = model.iter().flat_map(frame).collect();
        prop_assert_eq!(&fs::read(&path).unwrap(), &clean);

        // A tail no longer than one frame goes to a sidecar holding exactly
        // its bytes, and the log is cut back to its last good frame.
        let recovered_tail = match &ending {
            Ending::Clean => None,
            Ending::Torn(r, keep) => {
                let f = frame(r);
                Some(f[..1 + keep.index(f.len() - 1)].to_vec())
            }
            Ending::Zeros(n) => Some(vec![0; *n]),
            _ => None,
        };
        if let Some(tail) = recovered_tail {
            let bytes = [&clean[..], &tail].concat();
            fs::write(&path, &bytes).unwrap();
            let (log, report) = OpLogFile::open(&path).unwrap();
            prop_assert_eq!(log.read_all().unwrap(), &model[..]);
            prop_assert_eq!(report.discarded_tail_bytes, tail.len() as u64);
            prop_assert_eq!(report.discarded_tail_offset, clean.len() as u64);
            let sidecar = report.sidecar.clone().unwrap();
            prop_assert_eq!(sidecars(dir.path()), vec![sidecar.clone()]);
            prop_assert_eq!(&fs::read(&sidecar).unwrap(), &tail);
            drop(log);
            prop_assert_eq!(&fs::read(&path).unwrap(), &clean);
        }

        // A tail longer than one frame, or a damaged frame with a good frame
        // after it, is corruption at the first damaged frame, and the file
        // is left byte for byte as it was.
        let corrupted = match &ending {
            Ending::LongTail(n, b) => {
                Some(([&clean[..], &vec![*b; *n]].concat(), model.len() as u64))
            }
            Ending::Damage(which, at, mask) if model.len() >= 2 => {
                let starts: Vec<usize> = model
                    .iter()
                    .scan(0, |pos, r| {
                        let start = *pos;
                        *pos += frame(r).len();
                        Some(start)
                    })
                    .collect();
                let i = which.index(model.len() - 1);
                let range = starts[i]..starts[i + 1];
                let mut bytes = clean.clone();
                bytes[range.start + at.index(range.len())] ^= mask;
                Some((bytes, i as u64))
            }
            _ => None,
        };
        if let Some((bytes, index)) = corrupted {
            fs::write(&path, &bytes).unwrap();
            match OpLogFile::open(&path) {
                Err(KernelError::Corrupt { index: got }) => prop_assert_eq!(got, index),
                other => prop_assert!(
                    false,
                    "expected corruption at {}, got {:?}",
                    index,
                    other.map(|(l, _)| l.len())
                ),
            }
            prop_assert_eq!(&fs::read(&path).unwrap(), &bytes);
            prop_assert!(sidecars(dir.path()).is_empty());
        }
    }
}
