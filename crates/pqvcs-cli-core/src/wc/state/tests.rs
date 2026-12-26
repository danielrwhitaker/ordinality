use super::*;
use crate::ops::test_support::TestDir;

fn id(n: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[n])
}

fn entry(kind: EntryKind, n: u8) -> Entry {
    Entry {
        kind,
        target: id(n),
    }
}

fn rec(state: PathState) -> WcRecord {
    WcRecord {
        state,
        size: 7,
        mtime_ns: 1_000,
        fingerprint: None,
    }
}

/// One record of every state, and both optional shapes.
fn sample() -> WcState {
    let mut s = WcState::new(123);
    let mut put = |p: &str, st| {
        s.records.insert(p.as_bytes().to_vec(), rec(st));
    };
    put("a", PathState::Normal(entry(EntryKind::File, 1)));
    put("b/x", PathState::Normal(entry(EntryKind::Executable, 2)));
    put(
        "c",
        PathState::Unmaterialized {
            entry: entry(EntryKind::Directory, 3),
            reason: reason::KIND_MISMATCH.to_vec(),
        },
    );
    put(
        "d",
        PathState::Pending {
            wanted: Some(entry(EntryKind::File, 4)),
            disk: id(5),
            reason: reason::READ_ONLY.to_vec(),
        },
    );
    put(
        "e",
        PathState::Pending {
            wanted: None,
            disk: id(6),
            reason: reason::IN_USE.to_vec(),
        },
    );
    put("f", PathState::SymlinkAsFile { target: id(7) });
    put(
        "g",
        PathState::ConflictWritten {
            conflict: id(8),
            written: Some(id(9)),
        },
    );
    put(
        "h",
        PathState::ConflictWritten {
            conflict: id(10),
            written: None,
        },
    );
    put("sub", PathState::Normal(entry(EntryKind::Submodule, 11)));
    s
}

#[test]
fn round_trips_every_state() {
    let s = sample();
    let bytes = s.encode().unwrap();
    assert!(bytes.starts_with(b"pqvcs/wcstate/v1\0"));
    assert_eq!(WcState::decode(&bytes).unwrap(), s);
    let empty = WcState::new(0);
    assert_eq!(WcState::decode(&empty.encode().unwrap()).unwrap(), empty);
}

#[test]
fn encoding_matches_the_data_models_row() {
    // Built by hand from design.md, "Data Models", WC_State.
    let mut s = WcState::new(5);
    s.records.insert(
        b"p".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: None,
                disk: id(1),
                reason: b"r".to_vec(),
            },
            size: 2,
            mtime_ns: 3,
            fingerprint: None,
        },
    );
    let mut want = b"pqvcs/wcstate/v1\0".to_vec();
    want.extend(5u64.to_be_bytes());
    want.extend(1u32.to_be_bytes());
    want.extend(1u32.to_be_bytes());
    want.push(b'p');
    want.extend(3u64.to_be_bytes());
    want.extend(0u64.to_be_bytes());
    want.extend(0u32.to_be_bytes()); // absent target
    want.extend(6u32.to_be_bytes());
    want.extend(b"sha384");
    want.extend(48u32.to_be_bytes());
    want.extend(id(1).digest());
    want.extend(2u64.to_be_bytes());
    want.extend(3u64.to_be_bytes());
    want.extend(1u32.to_be_bytes());
    want.push(b'r');
    assert_eq!(s.encode().unwrap(), want);
}

enum RawId {
    Absent,
    Id(ObjectId),
    UnknownAlgorithm,
}

struct RawRecord<'a> {
    path: &'a [u8],
    code: u64,
    kind: u64,
    target: RawId,
    disk: RawId,
    reason: &'a [u8],
}

fn encode_raw_id(e: &mut Encoder, id: &RawId) {
    match id {
        RawId::Absent => e.absent(),
        RawId::Id(id) => id.encode_into(e),
        RawId::UnknownAlgorithm => {
            e.bytes(b"md5");
            e.bytes(b"");
        }
    }
}

fn encode_raw_records(records: &[RawRecord<'_>]) -> Vec<u8> {
    let mut e = Encoder::new(DomainTag::WC_STATE);
    e.u64(1);
    e.list(records, |e, record| {
        e.bytes(record.path);
        e.u64(record.code);
        e.u64(record.kind);
        encode_raw_id(e, &record.target);
        encode_raw_id(e, &record.disk);
        e.u64(7);
        e.u64(1_000);
        e.bytes(record.reason);
    });
    e.finish().unwrap()
}

fn raw_normal(path: &[u8], n: u8) -> RawRecord<'_> {
    RawRecord {
        path,
        code: 1,
        kind: EntryKind::File.code(),
        target: RawId::Id(id(n)),
        disk: RawId::Absent,
        reason: b"",
    }
}

fn invalid_field(bytes: &[u8]) -> &'static str {
    match WcState::decode(bytes).unwrap_err() {
        DecodeError::InvalidValue { field } => field,
        other => panic!("expected an invalid value, got {other:?}"),
    }
}

#[test]
fn decode_rejects_bad_path_order_entry_shapes_and_state_kinds() {
    let out_of_order = encode_raw_records(&[raw_normal(b"b", 1), raw_normal(b"a", 2)]);
    assert_eq!(invalid_field(&out_of_order), "wc-state path order");
    let duplicate = encode_raw_records(&[raw_normal(b"a", 1), raw_normal(b"a", 2)]);
    assert_eq!(invalid_field(&duplicate), "wc-state path order");

    for (name, record) in [
        (
            "kind zero with a target",
            RawRecord {
                kind: 0,
                target: RawId::Id(id(1)),
                ..raw_normal(b"a", 2)
            },
        ),
        (
            "file kind without a target",
            RawRecord {
                target: RawId::Absent,
                ..raw_normal(b"a", 1)
            },
        ),
    ] {
        let bytes = encode_raw_records(&[record]);
        assert_eq!(invalid_field(&bytes), "wc-state entry", "{name}");
    }

    for (name, code, kind, disk, reason) in [
        (
            "symlink-as-file with a file kind",
            4,
            EntryKind::File.code(),
            RawId::Absent,
            &b""[..],
        ),
        (
            "conflict-written with a file kind",
            5,
            EntryKind::File.code(),
            RawId::Absent,
            b"",
        ),
        (
            "pending without disk content",
            3,
            EntryKind::File.code(),
            RawId::Absent,
            b"read-only",
        ),
    ] {
        let record = RawRecord {
            path: b"a",
            code,
            kind,
            target: RawId::Id(id(1)),
            disk,
            reason,
        };
        let bytes = encode_raw_records(&[record]);
        assert_eq!(invalid_field(&bytes), "wc-state record", "{name}");
    }

    let unknown_algorithm = RawRecord {
        target: RawId::UnknownAlgorithm,
        ..raw_normal(b"a", 1)
    };
    let bytes = encode_raw_records(&[unknown_algorithm]);
    assert_eq!(invalid_field(&bytes), "object id algorithm");
}

#[test]
fn rejects_records_that_do_not_fit_their_state() {
    let good = sample().encode().unwrap();
    // Every strict prefix is truncated or malformed, never accepted.
    for n in 0..good.len() {
        assert!(WcState::decode(&good[..n]).is_err(), "prefix {n}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(WcState::decode(&trailing).is_err());

    let one = |state: PathState, path: &[u8]| {
        let mut s = WcState::new(1);
        s.records.insert(path.to_vec(), rec(state));
        s.encode().unwrap()
    };
    let normal = one(PathState::Normal(entry(EntryKind::File, 1)), b"a");
    // State code 9.
    let mut bad = normal.clone();
    let at = b"pqvcs/wcstate/v1\0".len() + 8 + 4 + 4 + 1;
    bad[at + 7] = 9;
    assert!(WcState::decode(&bad).is_err());
    // Normal with a directory kind.
    assert!(WcState::decode(&one(
        PathState::Normal(entry(EntryKind::Directory, 1)),
        b"a"
    ))
    .is_err());
    // A reason on a normal record, or none on an unmaterialized one.
    let mut s = WcState::decode(&normal).unwrap();
    let r = s.records.get_mut(&b"a"[..]).unwrap();
    r.state = PathState::Unmaterialized {
        entry: entry(EntryKind::File, 1),
        reason: vec![],
    };
    assert!(WcState::decode(&s.encode().unwrap()).is_err());
    // Paths with invalid names.
    for p in [&b""[..], b"a//b", b"a/", b".ord", b"x/.."] {
        assert!(WcState::decode(&one(PathState::Normal(entry(EntryKind::File, 1)), p)).is_err());
    }
    // Wrong tag.
    let mut tag = normal;
    tag[6] = b'X';
    assert!(WcState::decode(&tag).is_err());
}

#[test]
fn save_is_atomic_and_load_reads_it_back() {
    let dir = TestDir::new();
    assert_eq!(
        WcState::load_from(&dir.0.join(FILE_NAME)).unwrap(),
        WcState::default()
    );
    let s = sample();
    s.save_to(&dir.0).unwrap();
    assert_eq!(WcState::load_from(&dir.0.join(FILE_NAME)).unwrap(), s);
    // Saving again replaces it and leaves no temporary file.
    let t = WcState::new(9);
    t.save_to(&dir.0).unwrap();
    assert_eq!(WcState::load_from(&dir.0.join(FILE_NAME)).unwrap(), t);
    let names: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [FILE_NAME]);
    // A damaged file is an error, not an empty cache.
    fs::write(dir.0.join(FILE_NAME), b"pqvcs/wcstate/v1\0\x01").unwrap();
    assert!(WcState::load_from(&dir.0.join(FILE_NAME)).is_err());
}

#[test]
fn borrow_based_encode_matches_legacy_encoder_for_all_variants() {
    let s = sample();
    let legacy_encode = |state: &WcState| -> Vec<u8> {
        let mut e = Encoder::new(WcState::TAG);
        e.u64(state.written_ms);
        let records: Vec<(&[u8], &WcRecord)> = state.records.iter().collect();
        e.list(&records, |e, (path, rec)| {
            e.bytes(path);
            e.u64(rec.state.code());
            let entry = rec.state.entry();
            e.u64(entry.as_ref().map_or(0, |en| en.kind.code()));
            encode_opt_id(e, entry.as_ref().map(|en| &en.target));
            let disk = match &rec.state {
                PathState::Pending { disk, .. } => Some(disk),
                PathState::ConflictWritten { written, .. } => written.as_ref(),
                _ => None,
            };
            encode_opt_id(e, disk);
            e.u64(rec.size);
            e.u64(rec.mtime_ns);
            match &rec.state {
                PathState::Unmaterialized { reason, .. } | PathState::Pending { reason, .. } => {
                    e.bytes(reason);
                }
                _ => e.bytes(b""),
            }
        });
        e.finish().unwrap()
    };
    assert_eq!(s.encode().unwrap(), legacy_encode(&s));
    let empty = WcState::new(0);
    assert_eq!(empty.encode().unwrap(), legacy_encode(&empty));
}

#[test]
fn fast_path_needs_two_seconds_and_a_known_mtime() {
    let r = WcRecord {
        state: PathState::Normal(entry(EntryKind::File, 1)),
        size: 4,
        mtime_ns: 10_000_000_000,
        fingerprint: None,
    };
    let at = |ms| WcState::new(ms);
    assert!(at(12_000).is_fresh(&r, 4, 10_000_000_000, None));
    assert!(!at(11_999).is_fresh(&r, 4, 10_000_000_000, None));
    assert!(!at(12_000).is_fresh(&r, 5, 10_000_000_000, None));
    assert!(!at(12_000).is_fresh(&r, 4, 10_000_000_001, None));
    let unknown = WcRecord { mtime_ns: 0, ..r };
    assert!(!at(u64::MAX).is_fresh(&unknown, 4, 0, None));
}

#[test]
fn fast_path_uses_unix_fingerprint_with_subsecond_timestamps_and_falls_back_when_coarse() {
    let fp = WcFingerprint::Unix {
        dev: 7,
        ino: 99,
        ctime_ns: 10_000_500_000,
        mode: 0o100644,
    };
    let rec = WcRecord {
        state: PathState::Normal(entry(EntryKind::File, 1)),
        size: 4,
        mtime_ns: 10_000_250_000,
        fingerprint: Some(fp),
    };
    let at = |ms| WcState::new(ms);
    // Same millisecond or within 1 ms of latest(mtime_ns, ctime_ns) is not fresh.
    assert!(!at(10_000).is_fresh(&rec, 4, rec.mtime_ns, Some(fp)));
    assert!(!at(10_001).is_fresh(&rec, 4, rec.mtime_ns, Some(fp)));
    // Once written_ms is >= latest + 1 ms, matching fingerprint is fresh.
    assert!(at(10_002).is_fresh(&rec, 4, rec.mtime_ns, Some(fp)));

    // Any fingerprint field change must fail even past FAST_PATH_MARGIN_NS.
    for altered in [
        WcFingerprint::Unix {
            dev: 8,
            ino: 99,
            ctime_ns: 10_000_500_000,
            mode: 0o100644,
        },
        WcFingerprint::Unix {
            dev: 7,
            ino: 100,
            ctime_ns: 10_000_500_000,
            mode: 0o100644,
        },
        WcFingerprint::Unix {
            dev: 7,
            ino: 99,
            ctime_ns: 10_000_500_001,
            mode: 0o100644,
        },
        WcFingerprint::Unix {
            dev: 7,
            ino: 99,
            ctime_ns: 10_000_500_000,
            mode: 0o100755,
        },
    ] {
        assert!(!at(20_000).is_fresh(&rec, 4, rec.mtime_ns, Some(altered)));
    }

    // Missing current fingerprint falls back to FAST_PATH_MARGIN_NS (2s).
    assert!(!at(10_002).is_fresh(&rec, 4, rec.mtime_ns, None));
    assert!(at(12_001).is_fresh(&rec, 4, rec.mtime_ns, None));

    // Coarse whole-second timestamps fall back to FAST_PATH_MARGIN_NS (2s).
    let coarse_fp = WcFingerprint::Unix {
        dev: 7,
        ino: 99,
        ctime_ns: 10_000_000_000,
        mode: 0o100644,
    };
    let coarse = WcRecord {
        state: PathState::Normal(entry(EntryKind::File, 1)),
        size: 4,
        mtime_ns: 10_000_000_000,
        fingerprint: Some(coarse_fp),
    };
    assert!(!at(11_999).is_fresh(&coarse, 4, coarse.mtime_ns, Some(coarse_fp)));
    assert!(at(12_000).is_fresh(&coarse, 4, coarse.mtime_ns, Some(coarse_fp)));
}

#[test]
fn fingerprints_round_trip_and_reject_malformed_trailers() {
    let mut s = WcState::new(9_000);
    s.records.insert(
        b"a.txt".to_vec(),
        WcRecord {
            state: PathState::Normal(entry(EntryKind::File, 1)),
            size: 42,
            mtime_ns: 1_000_000_000,
            fingerprint: Some(WcFingerprint::Unix {
                dev: 7,
                ino: 99,
                ctime_ns: 2_000_000_000,
                mode: 0o100644,
            }),
        },
    );
    s.records.insert(
        b"link".to_vec(),
        WcRecord {
            state: PathState::Normal(entry(EntryKind::Symlink, 2)),
            size: 5,
            mtime_ns: 1_000_000_000,
            fingerprint: None,
        },
    );

    let encoded = s.encode().unwrap();
    assert_eq!(WcState::decode(&encoded).unwrap(), s);

    // An older v1 encoding without the fingerprint list decodes with None.
    let mut legacy = s.clone();
    for rec in legacy.records.values_mut() {
        rec.fingerprint = None;
    }
    let legacy_bytes = legacy.encode().unwrap();
    let decoded_legacy = WcState::decode(&legacy_bytes).unwrap();
    assert_eq!(decoded_legacy, legacy);

    // Every strict prefix except the exact v1 boundary and any trailing
    // byte must fail.
    for n in 0..encoded.len() {
        if n == legacy_bytes.len() {
            assert_eq!(WcState::decode(&encoded[..n]).unwrap(), legacy);
        } else {
            assert!(WcState::decode(&encoded[..n]).is_err(), "prefix {n}");
        }
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(WcState::decode(&trailing).is_err());

    // Appending an all-None fingerprint list or wrong-length list is rejected.
    let mut all_none = legacy_bytes.clone();
    all_none.extend(2u32.to_be_bytes());
    all_none.extend(0u64.to_be_bytes());
    all_none.extend(0u64.to_be_bytes());
    assert_eq!(invalid_field(&all_none), "wc-state fingerprints");

    let mut wrong_len = legacy_bytes;
    wrong_len.extend(1u32.to_be_bytes());
    wrong_len.extend(1u64.to_be_bytes());
    wrong_len.extend(7u64.to_be_bytes());
    wrong_len.extend(99u64.to_be_bytes());
    wrong_len.extend(2_000_000_000u64.to_be_bytes());
    wrong_len.extend(0o100644u64.to_be_bytes());
    assert_eq!(invalid_field(&wrong_len), "wc-state fingerprints");
}

#[test]
fn wc_records_lookup_mutation_range_and_delta_merge() {
    let mut records = WcRecords::new();
    for i in (0..40u8).rev() {
        let path = format!("dir/file_{i:02}.txt").into_bytes();
        records.insert(path, rec(PathState::Normal(entry(EntryKind::File, i))));
    }
    assert_eq!(records.len(), 40);
    assert!(records.keys().is_sorted());
    assert!(records.contains_key(&b"dir/file_05.txt"[..]));
    assert!(!records.contains_key(&b"dir/missing.txt"[..]));
    assert_eq!(records.index_of(&b"dir/file_00.txt"[..]), Some(0));

    // Small delta (in-place path).
    let small_upserts = vec![
        (
            b"dir/file_00.txt".to_vec(),
            rec(PathState::Normal(entry(EntryKind::Executable, 99))),
        ),
        (
            b"dir/new_00.txt".to_vec(),
            rec(PathState::Normal(entry(EntryKind::File, 100))),
        ),
    ];
    let small_deletes = vec![b"dir/file_01.txt".to_vec()];
    records.apply_delta(&small_upserts, &small_deletes);
    assert_eq!(records.len(), 40);
    assert!(!records.contains_key(&b"dir/file_01.txt"[..]));
    assert_eq!(
        records.get(&b"dir/file_00.txt"[..]).unwrap().state,
        PathState::Normal(entry(EntryKind::Executable, 99))
    );
    assert!(records.contains_key(&b"dir/new_00.txt"[..]));

    // Large delta (> 16 items, linear-time sorted merge path).
    let mut big_upserts = Vec::new();
    let mut big_deletes = Vec::new();
    for i in 10..25u8 {
        big_deletes.push(format!("dir/file_{i:02}.txt").into_bytes());
    }
    for i in 20..35u8 {
        big_upserts.push((
            format!("dir/file_{i:02}.txt").into_bytes(),
            rec(PathState::Normal(entry(EntryKind::File, i + 100))),
        ));
    }
    for i in 0..5u8 {
        big_upserts.push((
            format!("extra/item_{i:02}.txt").into_bytes(),
            rec(PathState::Normal(entry(EntryKind::File, i + 200))),
        ));
    }
    records.apply_delta(&big_upserts, &big_deletes);
    assert!(records.keys().is_sorted());
    // 10..20 deleted; 20..25 both deleted and upserted -> upsert wins.
    for i in 10..20u8 {
        assert!(!records.contains_key(format!("dir/file_{i:02}.txt").as_bytes()));
    }
    for i in 20..35u8 {
        assert_eq!(
            records
                .get(format!("dir/file_{i:02}.txt").as_bytes())
                .unwrap()
                .state,
            PathState::Normal(entry(EntryKind::File, i + 100))
        );
    }
    assert_eq!(records.keys_under(b"extra").len(), 5);
    assert!(records.any_under(b"dir", |r| matches!(
        &r.state,
        PathState::Normal(e) if e.kind == EntryKind::Executable
    )));
}

fn populated_state(count: usize, written_ms: u64) -> WcState {
    let mut s = WcState::new(written_ms);
    for i in 0..count {
        let path = format!("src/mod_{:04}/file_{:04}.rs", i / 50, i).into_bytes();
        s.records.insert(
            path,
            WcRecord {
                state: PathState::Normal(entry(EntryKind::File, (i % 250) as u8)),
                size: 100 + i as u64,
                mtime_ns: 1_000_000_000,
                fingerprint: Some(WcFingerprint::Unix {
                    dev: 1,
                    ino: i as u64 + 10,
                    ctime_ns: 1_000_000_000,
                    mode: 0o100644,
                }),
            },
        );
    }
    s
}

#[test]
fn journal_appends_deltas_and_timestamp_only_without_flushing_dir_on_existing_journal() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    let initial = populated_state(60, 10_000);
    initial.save_to(&dir.0).unwrap();
    let base_bytes = fs::read(&base_path).unwrap();
    assert!(!jpath.exists());

    let mut loaded = WcState::load_from(&base_path).unwrap();
    assert_eq!(loaded, initial);

    // First delta creates the journal file (flushes dir, does NOT rewrite base).
    let upsert_rec = WcRecord {
        state: PathState::Pending {
            wanted: Some(entry(EntryKind::File, 77)),
            disk: id(78),
            reason: reason::READ_ONLY.to_vec(),
        },
        size: 55,
        mtime_ns: 2_000_000_000,
        fingerprint: Some(WcFingerprint::Unix {
            dev: 3,
            ino: 44,
            ctime_ns: 2_000_000_000,
            mode: 0o100444,
        }),
    };
    let win_rec = WcRecord {
        state: PathState::Normal(entry(EntryKind::File, 79)),
        size: 66,
        mtime_ns: 2_500_000_000,
        fingerprint: Some(WcFingerprint::Windows {
            volume_serial: 0x1234_5678,
            file_index: 0x0001_0002_0003_0004,
            creation_time_ns: 2_400_000_000,
            file_attributes: 0x20,
        }),
    };
    let delta1 = WcStateDelta::Records {
        written_ms: 11_000,
        upserts: vec![
            (b"src/mod_0000/file_0000.rs".to_vec(), upsert_rec.clone()),
            (b"src/mod_0000/file_win.rs".to_vec(), win_rec.clone()),
        ],
        deletes: vec![b"src/mod_0000/file_0001.rs".to_vec()],
    };
    loaded.written_ms = 11_000;
    loaded.records.apply_delta(
        &[
            (b"src/mod_0000/file_0000.rs".to_vec(), upsert_rec),
            (b"src/mod_0000/file_win.rs".to_vec(), win_rec),
        ],
        &[b"src/mod_0000/file_0001.rs".to_vec()],
    );
    let _ = crate::repo::dir_flush_log::take();
    loaded.save_with_delta_to(&dir.0, Some(&delta1)).unwrap();
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes, "base untouched");
    assert!(jpath.exists(), "journal created");
    assert!(
        crate::repo::dir_flush_log::take().is_empty(),
        "creating rebuildable journal cache must not perform blocking dir flush"
    );
    let jlen_after_first = fs::metadata(&jpath).unwrap().len();
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded);

    // Second delta is TimestampOnly on existing journal -> 17 bytes, zero dir flush!
    let delta2 = WcStateDelta::TimestampOnly { written_ms: 15_000 };
    loaded.written_ms = 15_000;
    let _ = crate::repo::dir_flush_log::take();
    loaded.save_with_delta_to(&dir.0, Some(&delta2)).unwrap();
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes, "base untouched");
    assert!(
        crate::repo::dir_flush_log::take().is_empty(),
        "appending to existing journal must not flush dir"
    );
    assert_eq!(
        fs::metadata(&jpath).unwrap().len(),
        jlen_after_first + 17,
        "timestamp-only frame is 17 bytes"
    );
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded);
}

#[test]
fn journal_compacts_on_frame_count_and_size_thresholds() {
    // 1. Frame count threshold (> 256 frames).
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);
    let initial = populated_state(300, 10_000);
    initial.save_to(&dir.0).unwrap();
    let base_bytes = fs::read(&base_path).unwrap();

    let mut loaded = WcState::load_from(&base_path).unwrap();
    for i in 1..=JOURNAL_MAX_FRAMES {
        let ts = 10_000 + i as u64;
        loaded.written_ms = ts;
        let delta = WcStateDelta::TimestampOnly { written_ms: ts };
        loaded.save_with_delta_to(&dir.0, Some(&delta)).unwrap();
    }
    assert!(jpath.exists(), "journal stays active up to 256 frames");
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes);

    // 257th frame triggers compaction.
    let ts = 10_000 + (JOURNAL_MAX_FRAMES as u64) + 1;
    loaded.written_ms = ts;
    let _ = crate::repo::dir_flush_log::take();
    loaded
        .save_with_delta_to(
            &dir.0,
            Some(&WcStateDelta::TimestampOnly { written_ms: ts }),
        )
        .unwrap();
    assert!(!jpath.exists(), "compaction removes journal");
    assert_ne!(fs::read(&base_path).unwrap(), base_bytes, "base compacted");
    assert!(crate::repo::dir_flush_log::take().is_empty());
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded);

    // 2. Size threshold (> 10% of base file).
    let dir2 = TestDir::new();
    let base_path2 = dir2.0.join(FILE_NAME);
    let jpath2 = dir2.0.join(JOURNAL_FILE_NAME);
    let small_base = populated_state(30, 1_000);
    small_base.save_to(&dir2.0).unwrap();
    let base_bytes2 = fs::read(&base_path2).unwrap();
    let mut loaded2 = WcState::load_from(&base_path2).unwrap();
    let mut compacted = false;
    for i in 0..20usize {
        let p = format!("src/mod_0000/file_{:04}.rs", i % 30).into_bytes();
        let r = WcRecord {
            state: PathState::Normal(entry(EntryKind::File, (i + 1) as u8)),
            size: 500 + i as u64,
            mtime_ns: 2_000_000_000 + i as u64,
            fingerprint: None,
        };
        let delta = WcStateDelta::Records {
            written_ms: 2_000 + i as u64,
            upserts: vec![(p.clone(), r.clone())],
            deletes: Vec::new(),
        };
        loaded2.written_ms = 2_000 + i as u64;
        loaded2.records.insert(p, r);
        loaded2.save_with_delta_to(&dir2.0, Some(&delta)).unwrap();
        if !jpath2.exists() {
            compacted = true;
            break;
        }
    }
    assert!(
        compacted,
        "journal must compact once size exceeds 10% of base"
    );
    assert_ne!(fs::read(&base_path2).unwrap(), base_bytes2);
    assert_eq!(WcState::load_from(&base_path2).unwrap(), loaded2);
}

#[test]
fn stale_superseded_journal_is_ignored_and_replaced_on_next_delta() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    let g1 = populated_state(60, 1_000);
    g1.save_to(&dir.0).unwrap();
    let mut s1 = WcState::load_from(&base_path).unwrap();
    let delta1 = WcStateDelta::TimestampOnly { written_ms: 2_000 };
    s1.written_ms = 2_000;
    s1.save_with_delta_to(&dir.0, Some(&delta1)).unwrap();
    let stale_journal_bytes = fs::read(&jpath).unwrap();

    // Simulate atomic base replacement to G2 with a crash before unlinking J1.
    let g2 = populated_state(60, 5_000);
    g2.save_to(&dir.0).unwrap();
    fs::write(&jpath, &stale_journal_bytes).unwrap();

    let mut loaded = WcState::load_from(&base_path).unwrap();
    assert_eq!(loaded, g2, "stale journal for G1 must be ignored for G2");

    // Next delta on G2 atomically replaces the stale journal.
    let delta2 = WcStateDelta::TimestampOnly { written_ms: 9_000 };
    loaded.written_ms = 9_000;
    loaded.save_with_delta_to(&dir.0, Some(&delta2)).unwrap();
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded);
}

#[test]
fn corrupt_base_or_journal_returns_invalid_data_never_empty_state() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    let mut base = populated_state(60, 1_000);
    base.records.insert(
        b"unmat".to_vec(),
        rec(PathState::Unmaterialized {
            entry: entry(EntryKind::File, 1),
            reason: reason::KIND_MISMATCH.to_vec(),
        }),
    );
    base.records.insert(
        b"pend".to_vec(),
        rec(PathState::Pending {
            wanted: Some(entry(EntryKind::File, 2)),
            disk: id(3),
            reason: reason::READ_ONLY.to_vec(),
        }),
    );
    base.records.insert(
        b"conf".to_vec(),
        rec(PathState::ConflictWritten {
            conflict: id(4),
            written: Some(id(5)),
        }),
    );
    base.save_to(&dir.0).unwrap();

    let mut loaded = WcState::load_from(&base_path).unwrap();
    let conflict_rec = rec(PathState::ConflictWritten {
        conflict: id(6),
        written: None,
    });
    let d1 = WcStateDelta::Records {
        written_ms: 2_000,
        upserts: vec![(b"conf2".to_vec(), conflict_rec.clone())],
        deletes: vec![b"src/mod_0000/file_0000.rs".to_vec()],
    };
    loaded.written_ms = 2_000;
    loaded.records.insert(b"conf2".to_vec(), conflict_rec);
    loaded.records.remove(&b"src/mod_0000/file_0000.rs"[..]);
    loaded.save_with_delta_to(&dir.0, Some(&d1)).unwrap();
    let after_first_frame = loaded.clone();
    let first_frame_end = fs::metadata(&jpath).unwrap().len() as usize;

    let d2 = WcStateDelta::TimestampOnly { written_ms: 3_000 };
    loaded.written_ms = 3_000;
    loaded.save_with_delta_to(&dir.0, Some(&d2)).unwrap();

    let good_journal = fs::read(&jpath).unwrap();
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded);

    // Corrupting every single byte of the journal must fail closed with InvalidData.
    for i in 0..good_journal.len() {
        let mut bad = good_journal.clone();
        bad[i] ^= 0x01;
        fs::write(&jpath, &bad).unwrap();
        let err = WcState::load_from(&base_path).unwrap_err();
        assert!(
            matches!(&err, CliError::Io { source, .. } if source.kind() == io::ErrorKind::InvalidData),
            "byte flip at offset {i} must return InvalidData, got {err:?}"
        );
    }

    // Truncating the journal to every strict prefix except the exact
    // frame-1 boundary must fail closed.
    for n in 0..good_journal.len() {
        fs::write(&jpath, &good_journal[..n]).unwrap();
        if n == first_frame_end {
            assert_eq!(WcState::load_from(&base_path).unwrap(), after_first_frame);
        } else {
            let err = WcState::load_from(&base_path).unwrap_err();
            assert!(
                matches!(&err, CliError::Io { source, .. } if source.kind() == io::ErrorKind::InvalidData),
                "truncation at {n} must return InvalidData, got {err:?}"
            );
        }
    }

    // Trailing garbage byte must fail closed.
    let mut trailing = good_journal.clone();
    trailing.push(0x42);
    fs::write(&jpath, &trailing).unwrap();
    let err = WcState::load_from(&base_path).unwrap_err();
    assert!(
        matches!(&err, CliError::Io { source, .. } if source.kind() == io::ErrorKind::InvalidData),
        "trailing byte must return InvalidData, got {err:?}"
    );

    // Corrupting the base file must fail closed.
    fs::write(&jpath, &good_journal).unwrap();
    let mut bad_base = fs::read(&base_path).unwrap();
    bad_base[5] ^= 0xff;
    fs::write(&base_path, &bad_base).unwrap();
    let err = WcState::load_from(&base_path).unwrap_err();
    assert!(
        matches!(&err, CliError::Io { source, .. } if source.kind() == io::ErrorKind::InvalidData),
        "corrupt base must return InvalidData, got {err:?}"
    );
}

#[test]
fn windows_and_mixed_fingerprint_tags_round_trip_and_validate() {
    let mut s = WcState::new(12_000);
    s.records.insert(
        b"a_absent.txt".to_vec(),
        WcRecord {
            state: PathState::Normal(entry(EntryKind::File, 1)),
            size: 10,
            mtime_ns: 1_000_000_000,
            fingerprint: None,
        },
    );
    s.records.insert(
        b"b_unix.txt".to_vec(),
        WcRecord {
            state: PathState::Normal(entry(EntryKind::File, 2)),
            size: 20,
            mtime_ns: 2_000_000_000,
            fingerprint: Some(WcFingerprint::Unix {
                dev: 11,
                ino: 22,
                ctime_ns: 3_000_000_000,
                mode: 0o100755,
            }),
        },
    );
    s.records.insert(
        b"c_windows.txt".to_vec(),
        WcRecord {
            state: PathState::Normal(entry(EntryKind::File, 3)),
            size: 30,
            mtime_ns: 4_000_000_000,
            fingerprint: Some(WcFingerprint::Windows {
                volume_serial: 0xDEAD_BEEF,
                file_index: 0x0001_0002_0003_0004,
                creation_time_ns: 3_500_000_000,
                file_attributes: 0x20,
            }),
        },
    );

    let encoded = s.encode().unwrap();
    assert_eq!(WcState::decode(&encoded).unwrap(), s);

    let mut legacy = s.clone();
    for rec in legacy.records.values_mut() {
        rec.fingerprint = None;
    }
    let legacy_bytes = legacy.encode().unwrap();
    assert_eq!(WcState::decode(&legacy_bytes).unwrap(), legacy);

    // Every strict prefix except the exact v1 boundary must fail.
    for n in 0..encoded.len() {
        if n == legacy_bytes.len() {
            assert_eq!(WcState::decode(&encoded[..n]).unwrap(), legacy);
        } else {
            assert!(WcState::decode(&encoded[..n]).is_err(), "prefix {n}");
        }
    }

    // Unknown fingerprint tag (3) is rejected.
    let mut bad_tag = legacy_bytes.clone();
    bad_tag.extend(3u32.to_be_bytes());
    bad_tag.extend(3u64.to_be_bytes());
    bad_tag.extend(0u64.to_be_bytes());
    bad_tag.extend(0u64.to_be_bytes());
    assert_eq!(invalid_field(&bad_tag), "wc-state fingerprint");

    // Out-of-range u32 volume_serial for Windows tag 2 is rejected.
    let mut bad_vol = legacy_bytes.clone();
    bad_vol.extend(3u32.to_be_bytes());
    bad_vol.extend(0u64.to_be_bytes());
    bad_vol.extend(0u64.to_be_bytes());
    bad_vol.extend(2u64.to_be_bytes());
    bad_vol.extend((u64::from(u32::MAX) + 1).to_be_bytes());
    bad_vol.extend(1u64.to_be_bytes());
    bad_vol.extend(1u64.to_be_bytes());
    bad_vol.extend(0x20u64.to_be_bytes());
    assert_eq!(
        invalid_field(&bad_vol),
        "wc-state fingerprint volume_serial"
    );

    // Out-of-range u32 file_attributes for Windows tag 2 is rejected.
    let mut bad_attrs = legacy_bytes;
    bad_attrs.extend(3u32.to_be_bytes());
    bad_attrs.extend(0u64.to_be_bytes());
    bad_attrs.extend(0u64.to_be_bytes());
    bad_attrs.extend(2u64.to_be_bytes());
    bad_attrs.extend(1u64.to_be_bytes());
    bad_attrs.extend(1u64.to_be_bytes());
    bad_attrs.extend(1u64.to_be_bytes());
    bad_attrs.extend((u64::from(u32::MAX) + 1).to_be_bytes());
    assert_eq!(
        invalid_field(&bad_attrs),
        "wc-state fingerprint file_attributes"
    );
}
