use super::*;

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
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    loaded.save_with_delta_to(&dir.0, Some(&delta1)).unwrap();
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes, "base untouched");
    assert!(jpath.exists(), "journal created");
    assert!(
        pqvcs_cli_core::repo::dir_flush_log::take().is_empty(),
        "creating rebuildable journal cache must not perform blocking dir flush"
    );
    let jlen_after_first = fs::metadata(&jpath).unwrap().len();
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded);

    // Second delta is TimestampOnly on existing journal -> 17 bytes, zero dir flush!
    let delta2 = WcStateDelta::TimestampOnly { written_ms: 15_000 };
    loaded.written_ms = 15_000;
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    loaded.save_with_delta_to(&dir.0, Some(&delta2)).unwrap();
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes, "base untouched");
    assert!(
        pqvcs_cli_core::repo::dir_flush_log::take().is_empty(),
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
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    loaded
        .save_with_delta_to(
            &dir.0,
            Some(&WcStateDelta::TimestampOnly { written_ms: ts }),
        )
        .unwrap();
    assert!(!jpath.exists(), "compaction removes journal");
    assert_ne!(fs::read(&base_path).unwrap(), base_bytes, "base compacted");
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());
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
