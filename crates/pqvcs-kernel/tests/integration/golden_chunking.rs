//! Golden FastCDC boundary vector (vectors/chunking/).
//!
//! Chunk boundaries are part of the format. The input is rebuilt from the seed
//! in the vector file, stored with the default parameters, and the resulting
//! manifest's chunk offsets, lengths and Object_ID must match the file.

use pqvcs_kernel_test_support::vector_file;

use pqvcs_kernel::chunk::{
    read_file, read_file_to_writer, store_file, store_file_reader, ChunkerParams,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::FileManifest;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use vector_file::{be_u64, parse};

/// The input generator the vector file describes: SHA-384(seed || u64_be(i)) blocks.
fn seeded_input(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 48);
    let mut i: u64 = 0;
    while out.len() < len {
        let mut block = seed.to_vec();
        block.extend_from_slice(&i.to_be_bytes());
        out.extend(HashAlgorithm::Sha384.digest(&block));
        i += 1;
    }
    out.truncate(len);
    out
}

#[test]
fn fastcdc_boundaries_are_pinned() {
    for case in parse(include_str!(
        "../../vectors/chunking/fastcdc-2020-seeded-4mib.txt"
    )) {
        let len = usize::try_from(case.u64("length")).unwrap();
        let data = seeded_input(case.one("seed"), len);
        assert_eq!(
            HashAlgorithm::Sha384.digest(&data),
            case.one("input_sha384"),
            "{}: input generator",
            case.id
        );

        let params = ChunkerParams {
            min: case.u64("min").try_into().unwrap(),
            avg: case.u64("avg").try_into().unwrap(),
            max: case.u64("max").try_into().unwrap(),
            normalization: case.u64("normalization").try_into().unwrap(),
        };
        assert_eq!(params, ChunkerParams::default(), "{}", case.id);

        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let id = store_file(&store, HashAlgorithm::Sha384, &data, &params).unwrap();
        assert_eq!(
            id.digest(),
            case.one("manifest_sha384"),
            "{}: manifest ID",
            case.id
        );

        let manifest = FileManifest::decode(&store.get(&id).unwrap()).unwrap();
        let offsets: Vec<u64> = case.all("chunk_offset").into_iter().map(be_u64).collect();
        let lengths: Vec<u64> = case.all("chunk_length").into_iter().map(be_u64).collect();
        let actual: Vec<u64> = manifest.chunks.iter().map(|(_, l)| *l).collect();
        assert_eq!(actual, lengths, "{}: chunk lengths", case.id);
        let mut at = 0;
        for (offset, length) in offsets.iter().zip(&lengths) {
            assert_eq!(*offset, at, "{}: chunk offsets", case.id);
            at += length;
        }
        assert_eq!(at, case.u64("length"));
        assert_eq!(read_file(&store, &id).unwrap(), data);

        // Streaming writes and reads must produce bit-identical results on every golden vector.
        let stream_store = MemoryStore::new(HashAlgorithm::Sha384);
        let (stream_id, stream_len) = store_file_reader(
            &stream_store,
            HashAlgorithm::Sha384,
            std::io::Cursor::new(&data),
            &params,
        )
        .unwrap();
        assert_eq!(stream_id, id, "{}: streaming manifest ID", case.id);
        assert_eq!(stream_len, case.u64("length"), "{}: streaming len", case.id);
        let stream_manifest = FileManifest::decode(&stream_store.get(&stream_id).unwrap()).unwrap();
        assert_eq!(
            stream_manifest, manifest,
            "{}: streaming manifest differs",
            case.id
        );
        let mut streamed_out = Vec::new();
        let written = read_file_to_writer(&stream_store, &stream_id, &mut streamed_out).unwrap();
        assert_eq!(written, case.u64("length"));
        assert_eq!(streamed_out, data);
    }
}
