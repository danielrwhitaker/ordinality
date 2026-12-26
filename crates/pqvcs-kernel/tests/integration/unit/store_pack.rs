use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use std::fs::{self};
use std::io::{self};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::pack::{
    contains_in_packs, get_from_packs, list_orphaned_packs, publish_hook, write_pack,
    write_pack_stream, write_v1_pack, COMP_LZ4, COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW, COMP_RAW,
    ENTRY_CRC_LEN, ENTRY_HEADER_LEN, HEADER_LEN, MAX_DELTA_CHAIN_DEPTH, TRAILER_LEN,
};
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel_test_support::unit_test_dir::TestDir;

#[test]
fn round_trip_compressed_and_raw_objects() {
    let dir = TestDir::new("pack-roundtrip");
    let packs = dir.path().join("packs");

    // Highly compressible blob
    let compressible = Blob {
        content: vec![b'A'; 16_384],
    }
    .encode()
    .unwrap();
    let id1 = ObjectId::of_encoded(HashAlgorithm::Sha384, &compressible);

    // Tiny / incompressible blob
    let tiny = Blob {
        content: b"hi".to_vec(),
    }
    .encode()
    .unwrap();
    let id2 = ObjectId::of_encoded(HashAlgorithm::Sha384, &tiny);

    // Random incompressible blob
    let mut rand_bytes = vec![0u8; 4096];
    aws_lc_rs::rand::fill(&mut rand_bytes).unwrap();
    let random_blob = Blob {
        content: rand_bytes,
    }
    .encode()
    .unwrap();
    let id3 = ObjectId::of_encoded(HashAlgorithm::Sha384, &random_blob);

    let summary = write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![
            (id1.clone(), compressible.clone()),
            (id2.clone(), tiny.clone()),
            (id3.clone(), random_blob.clone()),
            // Duplicate should be deduplicated
            (id1.clone(), compressible.clone()),
        ],
    )
    .unwrap();

    assert_eq!(summary.object_count, 3);
    assert!(
        summary.pack_bytes < summary.uncompressed_bytes,
        "expected compression: pack={} uncompressed={}",
        summary.pack_bytes,
        summary.uncompressed_bytes
    );

    assert!(contains_in_packs(&packs, &id1).unwrap());
    assert!(contains_in_packs(&packs, &id2).unwrap());
    assert!(contains_in_packs(&packs, &id3).unwrap());
    assert_eq!(get_from_packs(&packs, &id1).unwrap(), Some(compressible));
    assert_eq!(get_from_packs(&packs, &id2).unwrap(), Some(tiny));
    assert_eq!(get_from_packs(&packs, &id3).unwrap(), Some(random_blob));

    let missing = ObjectId::of_encoded(HashAlgorithm::Sha384, b"missing");
    assert!(!contains_in_packs(&packs, &missing).unwrap());
    assert_eq!(get_from_packs(&packs, &missing).unwrap(), None);
}

#[test]
fn corrupt_pack_payload_returns_integrity_error() {
    let dir = TestDir::new("pack-corrupt");
    let packs = dir.path().join("packs");

    let blob = Blob {
        content: b"hello packfile world ".repeat(100),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);

    let summary = write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), blob)]).unwrap();

    // Flip a byte inside the pack payload
    let mut data = fs::read(&summary.pack_path).unwrap();
    let mid = data.len() / 2;
    data[mid] ^= 0xFF;
    fs::write(&summary.pack_path, &data).unwrap();

    assert!(matches!(
        get_from_packs(&packs, &id),
        Err(KernelError::Integrity(ref got)) if *got == id
    ));
}

#[test]
fn corrupt_index_returns_invalid_data() {
    let dir = TestDir::new("idx-corrupt");
    let packs = dir.path().join("packs");

    let blob = Blob {
        content: b"indexed".to_vec(),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);

    let summary = write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), blob)]).unwrap();

    let mut idx = fs::read(&summary.idx_path).unwrap();
    idx[HEADER_LEN + 1] ^= 0x01;
    fs::write(&summary.idx_path, &idx).unwrap();

    assert!(matches!(
        get_from_packs(&packs, &id),
        Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
    ));
}

#[test]
fn simulated_crash_before_idx_publish_leaves_pack_orphaned() {
    let dir = TestDir::new("pack-crash");
    let packs = dir.path().join("packs");

    let blob = Blob {
        content: b"crash test".to_vec(),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);

    publish_hook::fail_before_idx();
    assert!(write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), blob)]).is_err());

    // No published index exists, so readers ignore the orphaned .pack.
    assert!(!contains_in_packs(&packs, &id).unwrap());
    assert_eq!(get_from_packs(&packs, &id).unwrap(), None);

    // Orphaned .pack is discoverable for GC cleanup.
    let orphans = list_orphaned_packs(&packs).unwrap();
    assert_eq!(orphans.len(), 1);
}

#[test]
fn write_pack_produces_byte_identical_pack_and_index_across_orders() {
    let dir_a = TestDir::new("pack-det-a");
    let dir_b = TestDir::new("pack-det-b");
    let packs_a = dir_a.path().join("packs");
    let packs_b = dir_b.path().join("packs");

    let mut objects: Vec<(ObjectId, Vec<u8>)> = (0..64)
        .map(|i| {
            let content = if i % 3 == 0 {
                vec![u8::try_from(i).unwrap(); 2048]
            } else {
                format!("deterministic-entry-{i}").into_bytes()
            };
            let encoded = Blob { content }.encode().unwrap();
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
            (id, encoded)
        })
        .collect();

    let sum_a = write_pack(&packs_a, HashAlgorithm::Sha384, objects.clone()).unwrap();
    objects.reverse();
    objects.push(objects[0].clone());
    let sum_b = write_pack(&packs_b, HashAlgorithm::Sha384, objects).unwrap();

    assert_eq!(sum_a.object_count, sum_b.object_count);
    assert_eq!(sum_a.pack_bytes, sum_b.pack_bytes);
    assert_eq!(sum_a.idx_bytes, sum_b.idx_bytes);
    assert_eq!(sum_a.pack_path.file_name(), sum_b.pack_path.file_name());
    assert_eq!(
        fs::read(&sum_a.pack_path).unwrap(),
        fs::read(&sum_b.pack_path).unwrap()
    );
    assert_eq!(
        fs::read(&sum_a.idx_path).unwrap(),
        fs::read(&sum_b.idx_path).unwrap()
    );
}

#[test]
fn pack_trailer_crc_matches_full_scan_across_raw_and_lz4_entries() {
    let dir = TestDir::new("pack-trailer-crc");
    let packs = dir.path().join("packs");

    let compressible = Blob {
        content: vec![b'Z'; 12_288],
    }
    .encode()
    .unwrap();
    let id_lz4 = ObjectId::of_encoded(HashAlgorithm::Sha384, &compressible);

    let tiny = Blob {
        content: b"raw".to_vec(),
    }
    .encode()
    .unwrap();
    let id_tiny = ObjectId::of_encoded(HashAlgorithm::Sha384, &tiny);

    let empty = Blob {
        content: Vec::new(),
    }
    .encode()
    .unwrap();
    let id_empty = ObjectId::of_encoded(HashAlgorithm::Sha384, &empty);

    let mut rand_bytes = vec![0u8; 4096];
    aws_lc_rs::rand::fill(&mut rand_bytes).unwrap();
    let random_blob = Blob {
        content: rand_bytes,
    }
    .encode()
    .unwrap();
    let id_raw = ObjectId::of_encoded(HashAlgorithm::Sha384, &random_blob);

    let summary = write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![
            (id_lz4.clone(), compressible.clone()),
            (id_tiny.clone(), tiny.clone()),
            (id_empty.clone(), empty.clone()),
            (id_raw.clone(), random_blob.clone()),
        ],
    )
    .unwrap();

    let pack_bytes = fs::read(&summary.pack_path).unwrap();
    assert_eq!(u64::try_from(pack_bytes.len()).unwrap(), summary.pack_bytes);
    assert!(pack_bytes.len() > HEADER_LEN + TRAILER_LEN);

    let body_len = pack_bytes.len() - TRAILER_LEN;
    let expected_crc = crc32c::crc32c(&pack_bytes[..body_len]);
    let actual_crc = u32::from_be_bytes(pack_bytes[body_len..].try_into().unwrap());
    assert_eq!(actual_crc, expected_crc);

    // Verify both raw and LZ4 entries are present in the written pack.
    let mut saw_raw = false;
    let mut saw_lz4 = false;
    let mut pos = HEADER_LEN;
    while pos < body_len {
        let comp = pack_bytes[pos];
        match comp {
            COMP_RAW => saw_raw = true,
            COMP_LZ4 => saw_lz4 = true,
            COMP_OFS_DELTA_RAW | COMP_OFS_DELTA_LZ4 => {}
            other => panic!("unexpected compression flag {other}"),
        }
        let stored_len =
            u32::from_be_bytes(pack_bytes[pos + 5..pos + 9].try_into().unwrap()) as usize;
        pos += ENTRY_HEADER_LEN + stored_len + ENTRY_CRC_LEN;
    }
    assert_eq!(pos, body_len);
    assert!(saw_raw, "expected at least one raw entry");
    assert!(saw_lz4, "expected at least one LZ4 entry");

    assert_eq!(get_from_packs(&packs, &id_lz4).unwrap(), Some(compressible));
    assert_eq!(get_from_packs(&packs, &id_tiny).unwrap(), Some(tiny));
    assert_eq!(get_from_packs(&packs, &id_empty).unwrap(), Some(empty));
    assert_eq!(get_from_packs(&packs, &id_raw).unwrap(), Some(random_blob));
}

#[test]
fn write_pack_stream_reads_once_in_sorted_digest_order_and_is_deterministic() {
    use std::collections::HashMap;

    let dir_a = TestDir::new("pack-stream-det-a");
    let dir_b = TestDir::new("pack-stream-det-b");
    let packs_a = dir_a.path().join("packs");
    let packs_b = dir_b.path().join("packs");

    let mut payloads: HashMap<ObjectId, Vec<u8>> = HashMap::new();
    let mut ids_a = Vec::new();
    for i in 0..32u8 {
        let content = if i % 2 == 0 {
            vec![i; 4096]
        } else {
            format!("stream-object-{i}").into_bytes()
        };
        let encoded = Blob { content }.encode().unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        ids_a.push(id.clone());
        payloads.insert(id, encoded);
    }

    let mut ids_b = ids_a.clone();
    ids_b.reverse();
    ids_b.push(ids_a[0].clone()); // duplicate

    let mut load_order_a = Vec::new();
    let sum_a = write_pack_stream(&packs_a, HashAlgorithm::Sha384, ids_a, |id| {
        load_order_a.push(id.clone());
        Ok(payloads.get(id).unwrap().clone())
    })
    .unwrap();

    let mut load_order_b = Vec::new();
    let sum_b = write_pack_stream(&packs_b, HashAlgorithm::Sha384, ids_b, |id| {
        load_order_b.push(id.clone());
        Ok(payloads.get(id).unwrap().clone())
    })
    .unwrap();

    assert_eq!(load_order_a.len(), 32);
    assert_eq!(load_order_a, load_order_b);
    for pair in load_order_a.windows(2) {
        assert!(pair[0].digest() < pair[1].digest());
    }
    assert_eq!(sum_a.pack_path.file_name(), sum_b.pack_path.file_name());
    assert_eq!(
        fs::read(&sum_a.pack_path).unwrap(),
        fs::read(&sum_b.pack_path).unwrap()
    );
    assert_eq!(
        fs::read(&sum_a.idx_path).unwrap(),
        fs::read(&sum_b.idx_path).unwrap()
    );
}

#[test]
fn write_pack_stream_mid_stream_error_cleans_up_temp_file() {
    let dir = TestDir::new("pack-stream-err");
    let packs = dir.path().join("packs");

    let b1 = Blob {
        content: b"first".to_vec(),
    }
    .encode()
    .unwrap();
    let b2 = Blob {
        content: b"second".to_vec(),
    }
    .encode()
    .unwrap();
    let id1 = ObjectId::of_encoded(HashAlgorithm::Sha384, &b1);
    let id2 = ObjectId::of_encoded(HashAlgorithm::Sha384, &b2);

    let mut calls = 0usize;
    let err = write_pack_stream(
        &packs,
        HashAlgorithm::Sha384,
        vec![id1.clone(), id2.clone()],
        |id| {
            calls += 1;
            if calls == 1 {
                Ok(if *id == id1 { b1.clone() } else { b2.clone() })
            } else {
                Err(KernelError::Integrity(id.clone()))
            }
        },
    )
    .unwrap_err();
    assert!(matches!(err, KernelError::Integrity(_)));

    let leftover: Vec<_> = fs::read_dir(&packs)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        leftover.is_empty(),
        "expected no leftover files: {leftover:?}"
    );
}

fn make_tree_object(
    file_count: usize,
    edited_idx: usize,
    edit_nonce: usize,
) -> (ObjectId, Vec<u8>) {
    let mut entries = Vec::with_capacity(file_count);
    for i in 0..file_count {
        let name = format!("file_{i:04}.txt").into_bytes();
        let content = if i == edited_idx {
            format!("edited-content-{i}-{edit_nonce}").into_bytes()
        } else {
            format!("base-content-{i}").into_bytes()
        };
        let blob = Blob { content }.encode().unwrap();
        let target = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);
        entries.push(TreeEntry {
            name,
            kind: EntryKind::File,
            target,
        });
    }
    let encoded = Tree::new(entries).unwrap().encode().unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
    (id, encoded)
}

#[test]
fn v2_delta_round_trip_compresses_similar_trees_and_blobs() {
    let dir_v1 = TestDir::new("pack-v1-compare");
    let dir_v2 = TestDir::new("pack-v2-delta");
    let packs_v1 = dir_v1.path().join("packs");
    let packs_v2 = dir_v2.path().join("packs");

    let mut objects = Vec::new();
    // 25 versions of a 120-file tree, each editing 1 file.
    for rev in 0..25 {
        objects.push(make_tree_object(120, rev % 120, rev));
    }
    // 10 versions of a 16 KiB source-like blob, each editing one line.
    let base_blob_text: String = (0..256)
        .map(|l| format!("fn line_{l:03}(x: u64) -> u64 {{ x.wrapping_add({l}) }}\n"))
        .collect();
    for rev in 0..10 {
        let mut text = base_blob_text.clone();
        text.push_str(&format!("// revision {rev} tail edit\n"));
        let encoded = Blob {
            content: text.into_bytes(),
        }
        .encode()
        .unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        objects.push((id, encoded));
    }

    let v1_sum = write_v1_pack(&packs_v1, HashAlgorithm::Sha384, objects.clone()).unwrap();
    let v2_sum = write_pack(&packs_v2, HashAlgorithm::Sha384, objects.clone()).unwrap();

    // Verify v2 magic and substantial compression improvement over v1.
    let v2_bytes = fs::read(&v2_sum.pack_path).unwrap();
    assert_eq!(&v2_bytes[..8], b"ORDPACK\x02");
    assert!(
        v2_sum.pack_bytes * 4 < v1_sum.pack_bytes,
        "expected >75% reduction over v1: v1={} v2={}",
        v1_sum.pack_bytes,
        v2_sum.pack_bytes
    );

    // Confirm delta entries are actually present in the v2 packfile.
    let body_len = v2_bytes.len() - TRAILER_LEN;
    let mut pos = HEADER_LEN;
    let mut delta_count = 0usize;
    while pos < body_len {
        let comp = v2_bytes[pos];
        if comp == COMP_OFS_DELTA_RAW || comp == COMP_OFS_DELTA_LZ4 {
            delta_count += 1;
        }
        let stored_len =
            u32::from_be_bytes(v2_bytes[pos + 5..pos + 9].try_into().unwrap()) as usize;
        pos += ENTRY_HEADER_LEN + stored_len + ENTRY_CRC_LEN;
    }
    assert_eq!(pos, body_len);
    assert!(
        delta_count >= 25,
        "expected delta entries, got {delta_count}"
    );

    // Every object round-trips identically from the v2 pack.
    for (id, expected) in &objects {
        assert_eq!(
            get_from_packs(&packs_v2, id).unwrap(),
            Some(expected.clone())
        );
    }
}

#[test]
fn mixed_v1_and_v2_packs_read_seamlessly() {
    let dir = TestDir::new("pack-mixed-v1-v2");
    let packs = dir.path().join("packs");

    let v1_objs: Vec<(ObjectId, Vec<u8>)> = (0..5).map(|i| make_tree_object(40, i, i)).collect();
    let v2_objs: Vec<(ObjectId, Vec<u8>)> = (5..10).map(|i| make_tree_object(40, i, i)).collect();

    let sum_v1 = write_v1_pack(&packs, HashAlgorithm::Sha384, v1_objs.clone()).unwrap();
    let sum_v2 = write_pack(&packs, HashAlgorithm::Sha384, v2_objs.clone()).unwrap();

    assert_eq!(&fs::read(&sum_v1.pack_path).unwrap()[..8], b"ORDPACK\x01");
    assert_eq!(&fs::read(&sum_v2.pack_path).unwrap()[..8], b"ORDPACK\x02");

    for (id, expected) in v1_objs.iter().chain(v2_objs.iter()) {
        assert!(contains_in_packs(&packs, id).unwrap());
        assert_eq!(get_from_packs(&packs, id).unwrap(), Some(expected.clone()));
    }
}

#[test]
fn v2_delta_pack_is_deterministic_across_input_orders() {
    let dir_a = TestDir::new("pack-v2-det-a");
    let dir_b = TestDir::new("pack-v2-det-b");
    let packs_a = dir_a.path().join("packs");
    let packs_b = dir_b.path().join("packs");

    let mut objects: Vec<(ObjectId, Vec<u8>)> =
        (0..20).map(|i| make_tree_object(60, i, i)).collect();

    let sum_a = write_pack(&packs_a, HashAlgorithm::Sha384, objects.clone()).unwrap();
    objects.reverse();
    objects.push(objects[0].clone());
    let sum_b = write_pack(&packs_b, HashAlgorithm::Sha384, objects).unwrap();

    assert_eq!(sum_a.pack_path.file_name(), sum_b.pack_path.file_name());
    assert_eq!(
        fs::read(&sum_a.pack_path).unwrap(),
        fs::read(&sum_b.pack_path).unwrap()
    );
    assert_eq!(
        fs::read(&sum_a.idx_path).unwrap(),
        fs::read(&sum_b.idx_path).unwrap()
    );
}

#[test]
fn v2_delta_chain_depth_limit_enforced_on_write_and_read() {
    let dir = TestDir::new("pack-v2-depth");
    let packs = dir.path().join("packs");

    // Write 48 similar trees (> MAX_DELTA_CHAIN_DEPTH = 32); all must decode cleanly.
    let objects: Vec<(ObjectId, Vec<u8>)> =
        (0..48).map(|i| make_tree_object(80, i % 80, i)).collect();
    let summary = write_pack(&packs, HashAlgorithm::Sha384, objects.clone()).unwrap();
    for (id, expected) in &objects {
        assert_eq!(get_from_packs(&packs, id).unwrap(), Some(expected.clone()));
    }

    // Also verify the reader rejects a crafted packfile whose delta chain
    // exceeds MAX_DELTA_CHAIN_DEPTH (33 delta hops).
    let crafted_dir = TestDir::new("pack-v2-depth-reject");
    let crafted_packs = crafted_dir.path().join("packs");
    fs::create_dir_all(&crafted_packs).unwrap();

    let base_obj = Blob {
        content: vec![b'X'; 64],
    }
    .encode()
    .unwrap();
    let base_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &base_obj);

    // Build a trivial identity delta (base_len, target_len, COPY(0, base_obj.len())).
    let mut id_delta = Vec::new();
    let len_u8 = u8::try_from(base_obj.len()).unwrap();
    id_delta.push(len_u8);
    id_delta.push(len_u8);
    id_delta.push(0x80 | 0x10); // COPY offset=0, len=1 byte
    id_delta.push(len_u8);

    let chain_hops = MAX_DELTA_CHAIN_DEPTH + 1;
    let total_entries = chain_hops + 1;
    let mut pack_buf = Vec::new();
    let mut pack_hdr = [0u8; HEADER_LEN];
    pack_hdr[..8].copy_from_slice(b"ORDPACK\x02");
    pack_hdr[8] = 1; // SHA-384
    pack_hdr[12..16].copy_from_slice(&u32::try_from(total_entries).unwrap().to_be_bytes());
    pack_buf.extend_from_slice(&pack_hdr);

    // Entry 0: raw base
    let mut prev_offset = pack_buf.len() as u64;
    let mut hdr0 = [0u8; ENTRY_HEADER_LEN];
    hdr0[0] = COMP_RAW;
    hdr0[1..5].copy_from_slice(&u32::try_from(base_obj.len()).unwrap().to_be_bytes());
    hdr0[5..9].copy_from_slice(&u32::try_from(base_obj.len()).unwrap().to_be_bytes());
    let mut crc0 = crc32c::crc32c(&hdr0);
    crc0 = crc32c::crc32c_append(crc0, &base_obj);
    pack_buf.extend_from_slice(&hdr0);
    pack_buf.extend_from_slice(&base_obj);
    pack_buf.extend_from_slice(&crc0.to_be_bytes());

    // Entries 1..=33: chained COMP_OFS_DELTA_RAW each pointing to the previous entry
    let mut last_offset = prev_offset;
    let mut last_stored_len = 0u32;
    for _ in 0..chain_hops {
        let cur_offset = pack_buf.len() as u64;
        let rel_offset = cur_offset - prev_offset;
        let mut payload = Vec::with_capacity(8 + id_delta.len());
        payload.extend_from_slice(&rel_offset.to_be_bytes());
        payload.extend_from_slice(&id_delta);
        let stored_len = u32::try_from(payload.len()).unwrap();
        let mut hdr = [0u8; ENTRY_HEADER_LEN];
        hdr[0] = COMP_OFS_DELTA_RAW;
        hdr[1..5].copy_from_slice(&u32::try_from(base_obj.len()).unwrap().to_be_bytes());
        hdr[5..9].copy_from_slice(&stored_len.to_be_bytes());
        let mut crc = crc32c::crc32c(&hdr);
        crc = crc32c::crc32c_append(crc, &payload);
        pack_buf.extend_from_slice(&hdr);
        pack_buf.extend_from_slice(&payload);
        pack_buf.extend_from_slice(&crc.to_be_bytes());
        prev_offset = cur_offset;
        last_offset = cur_offset;
        last_stored_len = stored_len;
    }
    let pack_crc = crc32c::crc32c(&pack_buf);
    pack_buf.extend_from_slice(&pack_crc.to_be_bytes());
    fs::write(crafted_packs.join("pack-deep.pack"), &pack_buf).unwrap();

    // Index pointing `base_id` to the depth-33 delta entry.
    let mut idx_buf = Vec::new();
    let mut idx_hdr = [0u8; HEADER_LEN];
    idx_hdr[..8].copy_from_slice(b"ORDPIDX\x01");
    idx_hdr[8] = 1;
    idx_hdr[9] = 48;
    idx_hdr[12..16].copy_from_slice(&1u32.to_be_bytes());
    idx_buf.extend_from_slice(&idx_hdr);
    idx_buf.extend_from_slice(base_id.digest());
    idx_buf.extend_from_slice(&last_offset.to_be_bytes());
    idx_buf.extend_from_slice(&last_stored_len.to_be_bytes());
    idx_buf.extend_from_slice(&u32::try_from(base_obj.len()).unwrap().to_be_bytes());
    let idx_crc = crc32c::crc32c(&idx_buf);
    idx_buf.extend_from_slice(&idx_crc.to_be_bytes());
    fs::write(crafted_packs.join("pack-deep.idx"), &idx_buf).unwrap();

    assert!(matches!(
        get_from_packs(&crafted_packs, &base_id),
        Err(KernelError::Integrity(ref got)) if *got == base_id
    ));
    let _ = summary;
}

#[test]
fn v2_crc_corruption_detected_on_both_base_and_delta_entries() {
    let dir = TestDir::new("pack-v2-crc-corrupt");
    let packs = dir.path().join("packs");

    let objects: Vec<(ObjectId, Vec<u8>)> = (0..6).map(|i| make_tree_object(60, i, i)).collect();
    let summary = write_pack(&packs, HashAlgorithm::Sha384, objects.clone()).unwrap();
    let original_pack = fs::read(&summary.pack_path).unwrap();

    // Locate the first delta entry and its base offset in the written packfile.
    let body_len = original_pack.len() - TRAILER_LEN;
    let mut pos = HEADER_LEN;
    let mut delta_pos_and_base: Option<(usize, usize)> = None;
    let mut entry_index = 0usize;
    let mut sorted_ids: Vec<ObjectId> = objects.iter().map(|(id, _)| id.clone()).collect();
    sorted_ids.sort_by(|a, b| a.digest().cmp(b.digest()));
    let mut delta_id: Option<ObjectId> = None;

    while pos < body_len {
        let comp = original_pack[pos];
        let stored_len =
            u32::from_be_bytes(original_pack[pos + 5..pos + 9].try_into().unwrap()) as usize;
        if comp == COMP_OFS_DELTA_RAW || comp == COMP_OFS_DELTA_LZ4 {
            let rel_offset = u64::from_be_bytes(
                original_pack[pos + ENTRY_HEADER_LEN..pos + ENTRY_HEADER_LEN + 8]
                    .try_into()
                    .unwrap(),
            ) as usize;
            delta_pos_and_base = Some((pos, pos - rel_offset));
            delta_id = Some(sorted_ids[entry_index].clone());
            break;
        }
        pos += ENTRY_HEADER_LEN + stored_len + ENTRY_CRC_LEN;
        entry_index += 1;
    }

    let (delta_pos, base_pos) = delta_pos_and_base.expect("expected at least one delta entry");
    let target_id = delta_id.unwrap();

    // 1. Corrupt a byte inside the delta entry payload -> Integrity error.
    let mut corrupt_delta = original_pack.clone();
    corrupt_delta[delta_pos + ENTRY_HEADER_LEN + 8] ^= 0xFF;
    fs::write(&summary.pack_path, &corrupt_delta).unwrap();
    assert!(matches!(
        get_from_packs(&packs, &target_id),
        Err(KernelError::Integrity(ref got)) if *got == target_id
    ));

    // 2. Restore delta, corrupt a byte inside the base entry payload -> Integrity error
    //    when reading the dependent delta entry.
    let mut corrupt_base = original_pack.clone();
    corrupt_base[base_pos + ENTRY_HEADER_LEN] ^= 0xFF;
    fs::write(&summary.pack_path, &corrupt_base).unwrap();
    assert!(matches!(
        get_from_packs(&packs, &target_id),
        Err(KernelError::Integrity(ref got)) if *got == target_id
    ));
}

#[test]
fn crash_before_idx_during_consolidate_packs_preserves_old_packs() {
    let dir = TestDir::new("pack-consolidate-crash");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let mut ids_p1 = Vec::new();
    let mut ids_p2 = Vec::new();
    let mut expected = Vec::new();
    for i in 0..4 {
        let (_, bytes) = make_tree_object(30, i, i);
        let id = store.put(&bytes).unwrap();
        ids_p1.push(id.clone());
        expected.push((id, bytes));
    }
    store.pack_objects(&ids_p1).unwrap();
    store.remove_loose_objects(&ids_p1).unwrap();

    for i in 4..8 {
        let (_, bytes) = make_tree_object(30, i, i);
        let id = store.put(&bytes).unwrap();
        ids_p2.push(id.clone());
        expected.push((id, bytes));
    }
    store.pack_objects(&ids_p2).unwrap();
    store.remove_loose_objects(&ids_p2).unwrap();

    let packs_before = store.list_packs().unwrap();
    assert_eq!(packs_before.len(), 2);

    let all_ids: Vec<ObjectId> = expected.iter().map(|(id, _)| id.clone()).collect();
    publish_hook::fail_before_idx();
    assert!(store.consolidate_packs(Vec::new(), &all_ids).is_err());

    // Both previous packs remain intact and every object is still readable.
    let packs_after = store.list_packs().unwrap();
    assert_eq!(packs_after, packs_before);
    for (id, bytes) in &expected {
        assert_eq!(store.get(id).unwrap(), *bytes);
    }
    // The unpublished consolidated .pack is discoverable as an orphan for GC cleanup.
    assert_eq!(list_orphaned_packs(&store.packs_dir()).unwrap().len(), 1);
}
