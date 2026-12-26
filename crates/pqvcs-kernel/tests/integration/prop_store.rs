//! Property tests for the object stores (design.md Properties 6 and 7).

use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::spec_records::alg_name;
use pqvcs_kernel_test_support::strategies;
use pqvcs_kernel_test_support::test_dir;

use pqvcs_kernel::store::{FsStore, MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;
use proptest::prelude::*;
use strategies::{blob, chunk, file_manifest, hash_algorithm, Record};
use test_dir::TestDir;

/// Canonical bytes of any object kind a store accepts.
fn object_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        blob().prop_map(Record::Blob),
        chunk().prop_map(Record::Chunk),
        file_manifest().prop_map(Record::Manifest),
    ]
    .prop_map(|r| r.encode())
}

/// A sequence of objects in which some are stored more than once.
fn object_sequence() -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(object_bytes(), 1..8).prop_flat_map(|objs| {
        let n = objs.len();
        prop::collection::vec(0..n, 0..8).prop_map(move |repeats| {
            let mut seq = objs.clone();
            seq.extend(repeats.into_iter().map(|i| objs[i].clone()));
            seq
        })
    })
}

/// Stores `seq` in order and returns what `put` returned for each item.
fn put_all(store: &dyn ObjectStore, seq: &[Vec<u8>]) -> Vec<String> {
    seq.iter()
        .map(|o| store.put(o).expect("valid object").render())
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(100)))]

    // Feature: m1-trust-kernel, Property 6: Store round trip and idempotence on both backends
    #[test]
    fn prop_6_store_round_trip_and_idempotence(seq in object_sequence(), alg in hash_algorithm()) {
        let dir = TestDir::new("prop6");
        let mem = MemoryStore::new(alg);
        let fs = FsStore::new(dir.path(), alg);

        let mem_ids = put_all(&mem, &seq);
        let fs_ids = put_all(&fs, &seq);
        prop_assert_eq!(&mem_ids, &fs_ids);

        for store in [&mem as &dyn ObjectStore, &fs] {
            for (bytes, rendered) in seq.iter().zip(&mem_ids) {
                let id = store.put(bytes).unwrap();
                prop_assert_eq!(&id.render(), rendered);
                let got = store.get(&id).unwrap();
                prop_assert_eq!(&got, bytes);
                // Hashes to its ID, by the reference computation.
                prop_assert_eq!(
                    reference::hash::object_id_text(alg_name(alg), &got),
                    rendered.clone()
                );
                prop_assert!(store.contains(&id).unwrap());
            }
        }

        // Storing again changed nothing on disk.
        for bytes in &seq {
            let id = fs.put(bytes).unwrap();
            prop_assert_eq!(&std::fs::read(fs.object_path(&id)).unwrap(), bytes);
        }

        // Batched FsStore writes match single-object puts and round-trip cleanly.
        let batch_dir = TestDir::new("prop6-batch");
        let batch_fs = FsStore::new(batch_dir.path(), alg);
        let batch = batch_fs.batch();
        let batch_ids = put_all(&batch, &seq);
        batch.finish().unwrap();
        prop_assert_eq!(&batch_ids, &mem_ids);
        for (bytes, rendered) in seq.iter().zip(&mem_ids) {
            let id = batch_fs.put(bytes).unwrap();
            prop_assert_eq!(&id.render(), rendered);
            prop_assert_eq!(&batch_fs.get(&id).unwrap(), bytes);
        }
    }

    // Feature: m1-trust-kernel, Property 7: Corruption is detected on read
    #[test]
    fn prop_7_corruption_is_detected_on_read(
        bytes in object_bytes(),
        alg in hash_algorithm(),
        change in corruption(),
    ) {
        let dir = TestDir::new("prop7");
        let fs = FsStore::new(dir.path(), alg);
        let id = fs.put(&bytes).unwrap();
        let corrupted = change.apply(&bytes);
        prop_assert_ne!(&corrupted, &bytes);
        std::fs::write(fs.object_path(&id), &corrupted).unwrap();

        match fs.get(&id) {
            Err(KernelError::Integrity(bad)) => prop_assert_eq!(bad, id),
            other => prop_assert!(false, "expected an integrity error, got {:?}", other.map(|b| b.len())),
        }
    }
}

/// A non-empty change to a stored file.
#[derive(Debug, Clone)]
enum Corruption {
    /// XOR one byte (position chosen within the file) with a non-zero mask.
    Flip(prop::sample::Index, u8),
    /// Cut the file to a shorter length (chosen within the file).
    Truncate(prop::sample::Index),
    /// Append bytes.
    Extend(Vec<u8>),
}

impl Corruption {
    fn apply(&self, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        match self {
            Self::Flip(at, mask) => out[at.index(bytes.len())] ^= mask,
            Self::Truncate(at) => out.truncate(at.index(bytes.len())),
            Self::Extend(extra) => out.extend_from_slice(extra),
        }
        out
    }
}

fn corruption() -> impl Strategy<Value = Corruption> {
    prop_oneof![
        (any::<prop::sample::Index>(), 1u8..=255).prop_map(|(i, m)| Corruption::Flip(i, m)),
        any::<prop::sample::Index>().prop_map(Corruption::Truncate),
        prop::collection::vec(any::<u8>(), 1..64).prop_map(Corruption::Extend),
    ]
}
