//! Tree targets and the object store's kinds (E11; M2 design.md,
//! "Correctness Properties").

use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::spec_records::alg_name;
use pqvcs_kernel_test_support::strategies;
use pqvcs_kernel_test_support::test_dir;

use pqvcs_kernel::encoding::{Canonical, DomainTag};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Tree;
use pqvcs_kernel::store::{FsStore, MemoryStore, ObjectStore};
use pqvcs_kernel::{DecodeError, KernelError};
use proptest::prelude::*;
use strategies::{change_for, conflict_for, hash_algorithm, tree_for, view_for};
use test_dir::TestDir;

/// The tags of the object kinds a store accepts (M1 Requirement 4.4, M2
/// Requirement 2.11, M3 Requirement 2.9 and M5 R17/R18), from the spec.
const OBJECT_TAGS: [&str; 14] = [
    "pqvcs/blob/v1",
    "pqvcs/chunk/v1",
    "pqvcs/manifest/v1",
    "pqvcs/tree/v1",
    "pqvcs/change/v1",
    "pqvcs/view/v1",
    "pqvcs/view/v2",
    "pqvcs/view/v3",
    "pqvcs/conflict/v1",
    "pqvcs/conflict/v2",
    "pqvcs/gitcommit/v1",
    "pqvcs/gitsync/v1",
    "pqvcs/gitlink/v1",
    "pqvcs/agent-change-warrant/v1",
];

/// Bytes that start with a complete tag that is not an object kind: one of
/// the kernel's other tags, another version of an object tag, or any
/// zero-free string; then arbitrary bytes.
fn not_an_object() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    let others: Vec<Vec<u8>> = DomainTag::ALL
        .iter()
        .map(|t| t.name().as_bytes().to_vec())
        .filter(|t| !OBJECT_TAGS.iter().any(|o| o.as_bytes() == t))
        .collect();
    let tag = prop_oneof![
        prop::sample::select(others),
        (prop::sample::select(OBJECT_TAGS.to_vec()), 2u32..100).prop_map(|(t, v)| format!(
            "{}v{v}",
            &t[..t.len() - 2]
        )
        .into_bytes()),
        prop::collection::vec(1u8..=255, 0..40),
    ]
    .prop_filter("not an object tag", |t| {
        !OBJECT_TAGS.iter().any(|o| o.as_bytes() == t)
    });
    (tag, prop::collection::vec(any::<u8>(), 0..64))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(100)))]

    // Feature: m2-local-daily-driver, Property 5: Trees accept any target and hash without it
    #[test]
    fn prop_5_trees_accept_any_target_and_hash_without_it(
        (alg, tree, change, view, conflict) in hash_algorithm().prop_flat_map(|alg| (
            Just(alg), tree_for(alg), change_for(alg), view_for(alg), conflict_for(alg),
        )),
        (tag, rest) in not_an_object(),
    ) {
        // A Tree encodes, decodes and hashes from its own bytes. Its targets
        // are arbitrary digests: none is stored, none is of a known kind.
        let bytes = tree.encode().unwrap();
        prop_assert_eq!(&Tree::decode(&bytes).unwrap(), &tree);
        let id = ObjectId::of(alg, &tree).unwrap();
        prop_assert_eq!(
            id.render(),
            reference::hash::object_id_text(alg_name(alg), &bytes)
        );

        let dir = TestDir::new("prop5-m2");
        let mem = MemoryStore::new(alg);
        let fs = FsStore::new(dir.path(), alg);
        let mut unknown = tag.clone();
        unknown.push(0);
        unknown.extend_from_slice(&rest);
        for store in [&mem as &dyn ObjectStore, &fs] {
            // Every history kind is accepted, with no target present.
            for encoded in [
                bytes.clone(),
                change.encode().unwrap(),
                view.encode().unwrap(),
                conflict.encode().unwrap(),
            ] {
                let id = store.put(&encoded).unwrap();
                prop_assert_eq!(
                    id.render(),
                    reference::hash::object_id_text(alg_name(alg), &encoded)
                );
                prop_assert_eq!(store.get(&id).unwrap(), encoded);
            }
            // A kind the store doesn't know is refused as an unknown record.
            match store.put(&unknown) {
                Err(KernelError::Decode(DecodeError::UnknownRecord { tag: got })) => {
                    prop_assert_eq!(&got[..], &tag[..tag.len().min(64)]);
                }
                other => prop_assert!(false, "expected UnknownRecord, got {:?}", other),
            }
            let id = ObjectId::of_encoded(alg, &unknown);
            prop_assert!(!store.contains(&id).unwrap());
        }
    }
}
