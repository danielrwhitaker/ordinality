//! Property tests for the chunker (design.md Properties 8 and 9).

use pqvcs_kernel_test_support::strategies;

use pqvcs_kernel::chunk::{
    read_file, read_file_to_writer, store_file, store_file_reader, verify_chunk, CHUNKER_ID,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::{Chunk, FileManifest};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;
use proptest::prelude::*;
use strategies::{hash_algorithm, large_file, valid_chunker_params};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(256)))]

    // Feature: m1-trust-kernel, Property 8: Chunk sizes stay within bounds
    #[test]
    fn prop_8_chunk_sizes_stay_within_bounds(
        data in large_file(),
        params in valid_chunker_params(),
        alg in hash_algorithm(),
    ) {
        prop_assert!(params.validate().is_ok(), "strategy produced {:?}", params);
        let store = MemoryStore::new(alg);
        let id = store_file(&store, alg, &data, &params).unwrap();
        let manifest = FileManifest::decode(&store.get(&id).unwrap()).unwrap();

        prop_assert_eq!(&manifest.chunker_id, CHUNKER_ID);
        prop_assert_eq!(manifest.params, params);

        let (min, max) = (u64::from(params.min), u64::from(params.max));
        let (last, rest) = manifest.chunks.split_last().expect("at least one chunk");
        for (i, (_, len)) in rest.iter().enumerate() {
            prop_assert!((min..=max).contains(len), "chunk {} has length {} outside {}..={}", i, len, min, max);
        }
        prop_assert!(last.1 > 0 && last.1 <= max, "last chunk has length {}", last.1);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(100)))]

    // Feature: m1-trust-kernel, Property 9: Chunked files round trip and verify chunk by chunk
    #[test]
    fn prop_9_chunked_files_round_trip_and_verify_chunk_by_chunk(
        data in large_file(),
        params in valid_chunker_params(),
        alg in hash_algorithm(),
        pick in any::<prop::sample::Index>(),
        at in any::<prop::sample::Index>(),
        mask in 1u8..=255,
    ) {
        let store = MemoryStore::new(alg);
        let id = store_file(&store, alg, &data, &params).unwrap();
        prop_assert_eq!(read_file(&store, &id).unwrap(), data.clone());

        let stream_store = MemoryStore::new(alg);
        let (stream_id, stream_len) =
            store_file_reader(&stream_store, alg, std::io::Cursor::new(&data), &params).unwrap();
        prop_assert_eq!(&stream_id, &id);
        prop_assert_eq!(stream_len, data.len() as u64);
        let mut streamed_out = Vec::new();
        let written = read_file_to_writer(&stream_store, &stream_id, &mut streamed_out).unwrap();
        prop_assert_eq!(written, data.len() as u64);
        prop_assert_eq!(streamed_out, data.clone());

        let manifest = FileManifest::decode(&store.get(&id).unwrap()).unwrap();
        prop_assert_eq!(&id, &ObjectId::of(alg, &manifest).unwrap());
        let sum: u64 = manifest.chunks.iter().map(|(_, l)| l).sum();
        prop_assert_eq!(sum, data.len() as u64);
        prop_assert_eq!(manifest.total_length, data.len() as u64);

        // Each chunk verifies alone: only the manifest and that chunk's bytes are passed.
        let encoded: Vec<Vec<u8>> = manifest
            .chunks
            .iter()
            .map(|(cid, _)| store.get(cid).unwrap())
            .collect();
        for (i, enc) in encoded.iter().enumerate() {
            prop_assert!(verify_chunk(&manifest, i, enc).is_ok(), "chunk {} failed", i);
        }

        // A modified chunk fails, whether its content changes or its encoded bytes do.
        let i = pick.index(manifest.chunks.len());
        let mut content = Chunk::decode(&encoded[i]).unwrap().content;
        let j = at.index(content.len());
        content[j] ^= mask;
        let changed = Chunk { content }.encode().unwrap();
        prop_assert!(matches!(verify_chunk(&manifest, i, &changed), Err(KernelError::Integrity(_))));

        let mut flipped = encoded[i].clone();
        let j = at.index(flipped.len());
        flipped[j] ^= mask;
        prop_assert!(verify_chunk(&manifest, i, &flipped).is_err());
    }
}
