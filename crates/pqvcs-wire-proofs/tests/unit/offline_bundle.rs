use aws_lc_rs::digest;
use pqvcs_server_error::error::StorageFailure;
use pqvcs_wire_proofs::offline_bundle::{
    OfflineBundleBytes, OfflineBundleError, SequentialReader, SliceBundleBytes,
    DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES,
};

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let d = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

#[test]
fn skip_exact_reuses_bounded_scratch_for_empty_small_large_and_mixed_items() {
    let payload: Vec<u8> = (0..256u32)
        .map(|i| u8::try_from(i % 251).expect("byte"))
        .collect();
    let mut readable = SliceBundleBytes::new(&payload);
    let mut reader = SequentialReader::new(
        &mut readable,
        u64::try_from(payload.len()).expect("len"),
        32,
    );

    // Empty skips must not allocate scratch memory.
    reader.skip_exact(0, "item").expect("empty skip");
    assert!(reader.skip_scratch().is_empty());
    assert_eq!(reader.skip_scratch().capacity(), 0);
    assert_eq!(reader.position(), 0);

    // Small skips grow scratch to the largest item seen so far and reuse it.
    reader.skip_exact(8, "item").expect("8-byte skip");
    assert_eq!(reader.skip_scratch().len(), 8);
    reader.skip_exact(16, "item").expect("16-byte skip");
    assert_eq!(reader.skip_scratch().len(), 16);
    let ptr_at_16 = reader.skip_scratch().as_ptr();
    let cap_at_16 = reader.skip_scratch().capacity();
    reader.skip_exact(4, "item").expect("4-byte skip");
    reader.skip_exact(16, "item").expect("second 16-byte skip");
    assert_eq!(reader.skip_scratch().as_ptr(), ptr_at_16);
    assert_eq!(reader.skip_scratch().capacity(), cap_at_16);

    // Skipping an item larger than chunk_bytes caps scratch at chunk_bytes.
    reader.skip_exact(100, "item").expect("100-byte skip");
    assert_eq!(reader.skip_scratch().len(), 32);
    let ptr_at_max = reader.skip_scratch().as_ptr();
    let cap_at_max = reader.skip_scratch().capacity();
    reader.skip_exact(0, "item").expect("mid-stream empty skip");
    reader.skip_exact(112, "item").expect("112-byte skip");
    assert_eq!(reader.skip_scratch().as_ptr(), ptr_at_max);
    assert_eq!(reader.skip_scratch().capacity(), cap_at_max);
    assert_eq!(reader.position(), 256);
    assert_eq!(reader.finish().expect("digest"), sha384(&payload));

    // When chunk_bytes exceeds 65_536, scratch is still bounded to 64 KiB.
    let large_payload = vec![0x3cu8; 70_000];
    let mut large_readable = SliceBundleBytes::new(&large_payload);
    let mut large_reader = SequentialReader::new(
        &mut large_readable,
        u64::try_from(large_payload.len()).expect("len"),
        131_072,
    );
    large_reader
        .skip_exact(70_000, "item")
        .expect("large skip with >64KiB chunk_bytes");
    assert_eq!(large_reader.skip_scratch().len(), 65_536);
    assert_eq!(
        large_reader.finish().expect("digest"),
        sha384(&large_payload)
    );
}

#[test]
fn skip_exact_handles_short_reads_and_mid_item_truncation() {
    #[derive(Debug)]
    struct ChunkedShortBytes<'a> {
        bytes: &'a [u8],
        declared_len: u64,
        max_step: usize,
    }
    impl OfflineBundleBytes for ChunkedShortBytes<'_> {
        fn byte_len(&mut self) -> Result<u64, StorageFailure> {
            Ok(self.declared_len)
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
            let offset = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
            if offset >= self.bytes.len() {
                return Ok(0);
            }
            let count = self
                .bytes
                .len()
                .saturating_sub(offset)
                .min(buf.len())
                .min(self.max_step);
            let end = offset
                .checked_add(count)
                .ok_or(StorageFailure::BoundsExceeded)?;
            buf[..count].copy_from_slice(&self.bytes[offset..end]);
            Ok(count)
        }
    }

    let payload: Vec<u8> = (0..137u8).collect();
    let mut short = ChunkedShortBytes {
        bytes: &payload,
        declared_len: 137,
        max_step: 3,
    };
    let mut reader = SequentialReader::new(&mut short, 137, 16);
    reader.skip_exact(50, "item").expect("first short skip");
    reader.skip_exact(87, "item").expect("second short skip");
    assert_eq!(reader.position(), 137);
    assert_eq!(reader.finish().expect("digest"), sha384(&payload));

    // Mid-item truncation must report the exact EOF offset and restore skip_scratch.
    let mut truncated = ChunkedShortBytes {
        bytes: &payload[..47],
        declared_len: 137,
        max_step: 5,
    };
    let mut reader = SequentialReader::new(&mut truncated, 137, 16);
    reader.skip_exact(10, "item").expect("prefix skip");
    let err = reader
        .skip_exact(60, "item")
        .expect_err("mid-item EOF must fail");
    assert_eq!(err, OfflineBundleError::truncated("item", 47));
    assert_eq!(reader.skip_scratch().len(), 16);
}

#[test]
fn skip_exact_4096_skips_never_reallocates_skip_scratch() {
    let item_count = 4_096usize;
    let raw = vec![0xabu8; item_count * 16];
    let mut raw_readable = SliceBundleBytes::new(&raw);
    let mut reader = SequentialReader::new(
        &mut raw_readable,
        u64::try_from(raw.len()).expect("len"),
        DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES,
    );
    reader.skip_exact(16, "item").expect("first skip");
    let ptr = reader.skip_scratch().as_ptr();
    let cap = reader.skip_scratch().capacity();
    assert_eq!(reader.skip_scratch().len(), 16);
    for _ in 1..item_count {
        reader.skip_exact(16, "item").expect("subsequent skip");
        assert_eq!(reader.skip_scratch().as_ptr(), ptr);
        assert_eq!(reader.skip_scratch().capacity(), cap);
    }
    assert_eq!(reader.finish().expect("digest"), sha384(&raw));
}
