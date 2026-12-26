//! Golden vectors for Blob, Chunk and FileManifest (vectors/objects/).
//!
//! Each case's inputs are read from the vector file, the object is built from
//! them, and its encoding and Object_IDs must equal the file byte for byte.
//! These files are part of the open format spec: if this test fails, the
//! format changed.

use pqvcs_kernel_test_support::vector_file;

use pqvcs_kernel::chunk::ChunkerParams;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::{Blob, Chunk, FileManifest};
use vector_file::{be_u64, parse, Case};

fn check_ids<T: Canonical>(case: &Case, obj: &T) {
    let enc = obj.encode().unwrap();
    assert_eq!(enc, case.one("encoding"), "{}: encoding", case.id);
    for (alg, key) in [
        (HashAlgorithm::Sha384, "sha384"),
        (HashAlgorithm::Sha512, "sha512"),
    ] {
        let id = ObjectId::of(alg, obj).unwrap();
        assert_eq!(id.digest(), case.one(key), "{}: {key}", case.id);
        assert_eq!(
            id.render(),
            format!("{key}:{}", hex::encode(case.one(key))),
            "{}",
            case.id
        );
    }
}

#[test]
fn blob_vectors() {
    for case in parse(include_str!("../../vectors/objects/blob.txt")) {
        let blob = Blob {
            content: case.one("content").to_vec(),
        };
        check_ids(&case, &blob);
        assert_eq!(Blob::decode(case.one("encoding")).unwrap(), blob);
    }
}

#[test]
fn chunk_vectors() {
    for case in parse(include_str!("../../vectors/objects/chunk.txt")) {
        let chunk = Chunk {
            content: case.one("content").to_vec(),
        };
        check_ids(&case, &chunk);
        assert_eq!(Chunk::decode(case.one("encoding")).unwrap(), chunk);
    }
}

#[test]
fn manifest_vectors() {
    let cases = parse(include_str!("../../vectors/objects/manifest.txt"));
    for case in &cases {
        let algs = case.all("chunk_alg");
        let digests = case.all("chunk_digest");
        let lengths = case.all("chunk_length");
        assert_eq!(algs.len(), digests.len());
        assert_eq!(algs.len(), lengths.len());
        let chunks = algs
            .iter()
            .zip(&digests)
            .zip(&lengths)
            .map(|((a, d), l)| {
                let alg = HashAlgorithm::from_name(a).unwrap();
                (ObjectId::from_digest(alg, d).unwrap(), be_u64(l))
            })
            .collect();
        let manifest = FileManifest {
            chunker_id: String::from_utf8(case.one("chunker_id").to_vec()).unwrap(),
            params: ChunkerParams {
                min: case.u64("min").try_into().unwrap(),
                avg: case.u64("avg").try_into().unwrap(),
                max: case.u64("max").try_into().unwrap(),
                normalization: case.u64("normalization").try_into().unwrap(),
            },
            total_length: case.u64("total_length"),
            chunks,
        };
        check_ids(case, &manifest);
        assert_eq!(
            FileManifest::decode(case.one("encoding")).unwrap(),
            manifest
        );
    }

    // The two-chunks case names the Object_IDs of Chunk("hello") and Chunk("world").
    let two = cases.iter().find(|c| c.id == "two-chunks").unwrap();
    for (content, digest) in [&b"hello"[..], b"world"]
        .iter()
        .zip(two.all("chunk_digest"))
    {
        let chunk = Chunk {
            content: content.to_vec(),
        };
        assert_eq!(
            ObjectId::of(HashAlgorithm::Sha384, &chunk)
                .unwrap()
                .digest(),
            digest
        );
    }
}
