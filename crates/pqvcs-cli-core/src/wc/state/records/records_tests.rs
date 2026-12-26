use std::collections::BTreeMap;
use std::ops::Bound;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;

use super::{FlatEntries, WcRecords};
use crate::wc::state::{Entry, PathState, WcRecord};

fn entry(kind: EntryKind, tag: u8) -> Entry {
    Entry {
        kind,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag]),
    }
}

fn rec(tag: u8) -> WcRecord {
    WcRecord {
        state: PathState::Normal(entry(EntryKind::File, tag)),
        size: u64::from(tag),
        mtime_ns: u64::from(tag).saturating_mul(10),
        fingerprint: None,
    }
}

#[test]
fn wc_records_arena_lookup_range_retain_and_compaction() {
    let mut records = WcRecords::new();
    for i in (0..200u16).rev() {
        let path = format!("dir/{i:03}/long_segment_for_compaction_{i:03}.txt");
        records.insert(path.into_bytes(), rec((i % 251) as u8));
    }
    assert_eq!(records.len(), 200);
    assert!(records
        .keys()
        .zip(records.keys().skip(1))
        .all(|(a, b)| a < b));
    assert_eq!(
        records.index_of(b"dir/000/long_segment_for_compaction_000.txt".as_slice()),
        Some(0)
    );
    assert_eq!(
        records.get_index(0).map(|(p, r)| (p, r.size)),
        Some((b"dir/000/long_segment_for_compaction_000.txt".as_slice(), 0))
    );

    // Range and descendant queries.
    let desc = records.descendant_indices(b"dir/010");
    assert_eq!(desc.len(), 1);
    assert!(records.any_under(b"dir/010", |r| r.size == 10));
    assert!(!records.any_under(b"dir/010", |r| r.size == 11));

    let range_keys: Vec<&[u8]> = records
        .range((
            Bound::Included(b"dir/005/".as_slice()),
            Bound::Excluded(b"dir/008/".as_slice()),
        ))
        .map(|(k, _)| k)
        .collect();
    assert_eq!(range_keys.len(), 3);

    // Retain drops > 50% of bytes and triggers arena compaction while preserving
    // logical equality with a freshly constructed WcRecords.
    let bytes_before = records.inner.path_bytes.len();
    records.retain(|path, r| {
        if path.starts_with(b"dir/00") {
            r.size = r.size.saturating_add(1000);
            true
        } else {
            false
        }
    });
    assert_eq!(records.len(), 10);
    assert!(
        records.inner.path_bytes.len() < bytes_before,
        "arena must compact dead path bytes after bulk retain"
    );

    let mut fresh = WcRecords::new();
    for i in 0..10u16 {
        let path = format!("dir/{i:03}/long_segment_for_compaction_{i:03}.txt");
        let mut r = rec((i % 251) as u8);
        r.size = r.size.saturating_add(1000);
        fresh.insert(path.into_bytes(), r);
    }
    assert_eq!(records, fresh);
}

#[test]
fn wc_records_drain_and_retain_in_indices() {
    let mut records = WcRecords::new();
    for name in ["a", "b/1", "b/2", "b/3", "c"] {
        records.insert(name.as_bytes().to_vec(), rec(name.len() as u8));
    }
    let desc = records.descendant_indices(b"b");
    assert_eq!(desc, 1..4);
    records.retain_in_indices(desc, |path, _| path == b"b/2");
    let keys: Vec<&[u8]> = records.keys().collect();
    assert_eq!(keys, vec![b"a".as_slice(), b"b/2", b"c"]);

    let desc2 = records.descendant_indices(b"b");
    records.drain_indices(desc2);
    let keys2: Vec<&[u8]> = records.keys().collect();
    assert_eq!(keys2, vec![b"a".as_slice(), b"c"]);
}

#[test]
fn flat_entries_unsorted_finish_sub_slash_and_apply_delta() {
    // Sub-slash byte '-' (0x2D) < '/' (0x2F): DFS order puts "a/x" before "a-b",
    // so finish_unsorted must restore strict lexicographical byte order.
    let mut flat = FlatEntries::new();
    flat.push_unsorted(b"a/x", entry(EntryKind::File, 1));
    flat.push_unsorted(b"a-b", entry(EntryKind::File, 2));
    flat.push_unsorted(b"a/y", entry(EntryKind::File, 3));
    flat.finish_unsorted();

    let keys: Vec<&[u8]> = flat.keys().collect();
    assert_eq!(keys, vec![b"a-b".as_slice(), b"a/x", b"a/y"]);
    assert_eq!(flat.descendant_indices(b"a"), 1..3);
    assert_eq!(flat.iter_under(b"a").count(), 2);

    // Small delta (in-place path).
    let mut small_delta = BTreeMap::new();
    small_delta.insert(b"a/x".to_vec(), None);
    small_delta.insert(b"a/z".to_vec(), Some(entry(EntryKind::Executable, 9)));
    flat.apply_entry_delta(&small_delta);
    assert_eq!(
        flat.keys().collect::<Vec<_>>(),
        vec![b"a-b".as_slice(), b"a/y", b"a/z"]
    );
    assert_eq!(
        flat.get(b"a/z".as_slice()),
        Some(&entry(EntryKind::Executable, 9))
    );

    // Large delta (> 16 items, linear-time sorted merge path).
    let mut big_delta = BTreeMap::new();
    big_delta.insert(b"a-b".to_vec(), None);
    for i in 0..25u8 {
        big_delta.insert(
            format!("dir/f_{i:02}").into_bytes(),
            Some(entry(EntryKind::File, i)),
        );
    }
    flat.apply_entry_delta(&big_delta);
    assert!(!flat.contains_key(b"a-b".as_slice()));
    assert_eq!(flat.len(), 27);
    assert!(flat.keys().zip(flat.keys().skip(1)).all(|(a, b)| a < b));
}

#[test]
fn portability_warnings_for_added_matches_full_scan_filtered() {
    use std::path::Path;

    use crate::wc::portable::{portability_warnings, portability_warnings_for_added};

    let mut old_map = BTreeMap::new();
    old_map.insert(b"dir/Readme.md".to_vec(), entry(EntryKind::File, 1));
    old_map.insert(b"dir-extra/a.txt".to_vec(), entry(EntryKind::File, 2));
    old_map.insert(b"existing/file.txt".to_vec(), entry(EntryKind::File, 3));

    let mut new_map = old_map.clone();
    let added_paths = [
        b"dir/readme.md".to_vec(),
        b"CON.txt".to_vec(),
        b"dir-extra/b.txt".to_vec(),
        format!("deep/{}", "x".repeat(260)).into_bytes(),
    ];
    for (i, path) in added_paths.iter().enumerate() {
        new_map.insert(path.clone(), entry(EntryKind::File, (10 + i) as u8));
    }

    let flat_new = FlatEntries::from(new_map.clone());
    let root = Path::new("/tmp/repo");

    let mut added_slices: Vec<&[u8]> = added_paths.iter().map(Vec::as_slice).collect();
    added_slices.sort_unstable();
    let all_paths: Vec<&[u8]> = new_map.keys().map(Vec::as_slice).collect();
    let expected: Vec<_> = portability_warnings(root, &all_paths)
        .into_iter()
        .filter(|(p, _)| !old_map.contains_key(*p))
        .collect();
    let actual = portability_warnings_for_added(root, &added_slices, &flat_new);
    assert_eq!(actual, expected);
    assert!(!actual.is_empty());
}
