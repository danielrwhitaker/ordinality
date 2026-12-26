use std::io::{self, Read as _};

use fastcdc::v2020::FastCDC;

use pqvcs_kernel::encoding::Canonical;

use pqvcs_kernel::error::KernelError;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use pqvcs_kernel::object::{check_object, encode_content, Blob, Chunk, FileManifest, ObjectKind};
use pqvcs_kernel::store::ObjectStore;

use pipeline::{hash_chunk, prepare_chunk, run_pipelined_chunks, slice_chunk, store_chunks_serial};

use pqvcs_kernel::chunk::{
    encode_chunk, open_file, pipeline, read_blob_from_reader, read_file, read_file_prefix,
    read_file_to_writer, read_small_file_blob, store_file, store_file_reader, verify_chunk,
    ChunkerParams, SmallFileBlob, CHUNKER_ID, CHUNK_THRESHOLD, MAX_BATCH_CHUNKS,
};

use pqvcs_kernel::store::MemoryStore;

const MIB: usize = 1 << 20;

/// Deterministic filler: SHA-384 in counter mode.
fn filler(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 48);
    let mut i: u64 = 0;
    while out.len() < len {
        out.extend(HashAlgorithm::Sha384.digest(&i.to_be_bytes()));
        i += 1;
    }
    out.truncate(len);
    out
}

fn manifest_of(store: &MemoryStore, id: &ObjectId) -> FileManifest {
    FileManifest::decode(&store.get(id).unwrap()).unwrap()
}

/// A reader that yields at most `step` bytes per `read` call and injects
/// occasional `Interrupted` errors to exercise short-read handling.
struct ShortReader<'a> {
    data: &'a [u8],
    pos: usize,
    step: usize,
    calls: usize,
}

impl<'a> ShortReader<'a> {
    fn new(data: &'a [u8], step: usize) -> Self {
        Self {
            data,
            pos: 0,
            step,
            calls: 0,
        }
    }
}

impl io::Read for ShortReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.calls.is_multiple_of(5) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "retry"));
        }
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.step).min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

mod part_1;
mod part_2;
mod pipeline_tests;
mod reader_tests;
mod small_blob_tests;
