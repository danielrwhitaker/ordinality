use super::*;
use super::{filler, ShortReader, MIB};
use pqvcs_kernel::store::MemoryStore;

#[test]
fn read_small_file_blob_encodes_without_reallocation_and_handles_threshold_boundaries() {
    let header_len = pqvcs_kernel::object::content_header_len(Blob::TAG);
    for size in [0, 1, 17, 4_096, MIB - 1] {
        let data = filler(size);
        let mut cursor = io::Cursor::new(&data);
        let res = read_small_file_blob(&mut cursor, size as u64).unwrap();
        match res {
            SmallFileBlob::Blob { encoded, len } => {
                assert_eq!(len, size as u64);
                assert_eq!(
                    encoded,
                    Blob {
                        content: data.clone()
                    }
                    .encode()
                    .unwrap()
                );
                // Single upfront allocation: header + exact payload + 32-byte EOF probe slack.
                assert_eq!(
                    encoded.capacity(),
                    header_len + size + 32,
                    "unexpected reallocation at size {size}"
                );
            }
            SmallFileBlob::ReachedThreshold { .. } => {
                panic!("expected SmallFileBlob::Blob for size {size}");
            }
        }
    }

    // File growing between stat (small size_hint) and read: still under threshold.
    let grown_small = filler(8_192);
    let mut short = ShortReader::new(&grown_small, 1_000);
    match read_small_file_blob(&mut short, 64).unwrap() {
        SmallFileBlob::Blob { encoded, len } => {
            assert_eq!(len, grown_small.len() as u64);
            assert_eq!(
                encoded,
                Blob {
                    content: grown_small
                }
                .encode()
                .unwrap()
            );
        }
        SmallFileBlob::ReachedThreshold { .. } => panic!("expected Blob"),
    }

    // Files at or above CHUNK_THRESHOLD return ReachedThreshold with exact prefix,
    // and chaining with the remaining reader matches store_file bit-for-bit.
    let params = ChunkerParams::default();
    for size in [MIB, MIB + 1, MIB + 8_192] {
        let data = filler(size);
        let mut reader = ShortReader::new(&data, 65_537);
        let prefix = match read_small_file_blob(&mut reader, 4_096).unwrap() {
            SmallFileBlob::ReachedThreshold { prefix } => prefix,
            SmallFileBlob::Blob { .. } => panic!("expected ReachedThreshold at size {size}"),
        };
        assert_eq!(prefix.len(), MIB);
        assert_eq!(prefix, &data[..MIB]);

        let s_ref = MemoryStore::new(HashAlgorithm::Sha384);
        let s_chain = MemoryStore::new(HashAlgorithm::Sha384);
        let expected_id = store_file(&s_ref, HashAlgorithm::Sha384, &data, &params).unwrap();
        let mut chained = io::Cursor::new(prefix).chain(&mut reader);
        let (chained_id, chained_len) =
            store_file_reader(&s_chain, HashAlgorithm::Sha384, &mut chained, &params).unwrap();
        assert_eq!(chained_id, expected_id);
        assert_eq!(chained_len, size as u64);
    }

    // read_blob_from_reader keeps even >= CHUNK_THRESHOLD payloads as a single Blob.
    for size in [0, 64, MIB + 128] {
        let data = filler(size);
        let mut cursor = io::Cursor::new(&data);
        let (encoded, len) = read_blob_from_reader(&mut cursor, size as u64).unwrap();
        assert_eq!(len, size as u64);
        assert_eq!(encoded, Blob { content: data }.encode().unwrap());
    }
}
