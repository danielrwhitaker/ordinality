use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::log::{LogStorage, MemoryLogStorage};

use crate::log_backend_tests::entry;

#[test]
fn append_get_iter_and_len() {
    let mut log = MemoryLogStorage::new();
    assert!(log.is_empty());
    assert_eq!(log.iter().count(), 0);
    let entries: Vec<_> = (0..5).map(entry).collect();
    for (i, e) in entries.iter().enumerate() {
        log.append(e).unwrap();
        assert_eq!(log.len(), i as u64 + 1);
    }
    assert!(!log.is_empty());
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(&log.get(i as u64).unwrap(), e);
    }
    let all: Vec<_> = log.iter().map(Result::unwrap).collect();
    assert_eq!(all, entries);
}

#[test]
fn get_outside_the_log_is_an_error() {
    let mut log = MemoryLogStorage::new();
    assert!(matches!(log.get(0), Err(KernelError::InvalidParams(_))));
    log.append(&entry(1)).unwrap();
    assert!(log.get(0).is_ok());
    for index in [1, 2, u64::MAX] {
        assert!(matches!(log.get(index), Err(KernelError::InvalidParams(_))));
    }
}

#[test]
fn appending_leaves_earlier_entries_unchanged() {
    let mut log = MemoryLogStorage::new();
    log.append(&entry(0)).unwrap();
    let first = log.get(0).unwrap();
    log.append(&entry(0)).unwrap();
    log.append(&entry(1)).unwrap();
    assert_eq!(log.get(0).unwrap(), first);
    assert_eq!(log.len(), 3);
}
