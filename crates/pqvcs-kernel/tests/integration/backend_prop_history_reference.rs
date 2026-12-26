//! M2 encodings against the independent reference encoder (M2 design.md,
//! "Correctness Properties").
//!
//! The mapping below reads struct fields and matches enum variants only;
//! every code, ID string and field order comes from the spec through
//! `tests/reference/history.rs`.

use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::spec_records::alg_name;
use pqvcs_kernel_test_support::strategies;

use pqvcs_kernel::crypto::{PublicKey, SigAlgorithm};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ConflictOrigin, ConflictSide, EntryKind};
use proptest::prelude::*;
use reference::encoding::{object_id, Field};
use reference::history as spec;
use reference::keys as spec_keys;
use strategies::{history_record, HistoryRecord};

fn id(id: &ObjectId) -> Vec<Field> {
    object_id(alg_name(id.alg()), id.digest())
}

/// Entry_Kind numbers from M2 Requirement 2.3.
fn kind(k: EntryKind) -> u64 {
    match k {
        EntryKind::File => spec::KIND_FILE,
        EntryKind::Executable => spec::KIND_EXECUTABLE,
        EntryKind::Symlink => spec::KIND_SYMLINK,
        EntryKind::Directory => spec::KIND_DIRECTORY,
        EntryKind::Conflict => spec::KIND_CONFLICT,
        EntryKind::Submodule => spec::KIND_SUBMODULE,
    }
}

fn sig_alg_id(alg: SigAlgorithm) -> &'static str {
    match alg {
        SigAlgorithm::CompositeMlDsa87EcdsaP384 => spec_keys::ALG_RFC,
        SigAlgorithm::InterimMlDsa87EcdsaP384 => spec_keys::ALG_INTERIM,
        SigAlgorithm::MlDsa87 => spec_keys::ALG_STRICT,
    }
}

fn side(s: &ConflictSide) -> spec::Side {
    match (s.kind, &s.target) {
        (Some(k), Some(t)) => spec::Side {
            kind: kind(k),
            target: id(t),
        },
        _ => spec::Side::absent(),
    }
}

/// The ML-DSA key, then the ECDSA point for composite keys.
fn key_bytes(pk: &PublicKey) -> Vec<u8> {
    [pk.mldsa(), pk.ecdsa().unwrap_or_default()].concat()
}

/// The reference encoding of a record.
fn spec_encoding(r: &HistoryRecord) -> Vec<u8> {
    match r {
        HistoryRecord::Tree(t) => spec::tree(
            &t.entries()
                .iter()
                .map(|e| spec::Entry {
                    name: e.name.clone(),
                    kind: kind(e.kind),
                    target: id(&e.target),
                })
                .collect::<Vec<_>>(),
        ),
        HistoryRecord::Change(c) => spec::change(
            &c.id.0,
            &c.parents.iter().map(id).collect::<Vec<_>>(),
            &c.predecessors.iter().map(id).collect::<Vec<_>>(),
            &id(&c.tree),
            &c.description,
            c.time,
        ),
        HistoryRecord::View(v) => spec::view(
            &id(&v.working_copy),
            &v.branches()
                .iter()
                .map(|(n, r)| (n.clone(), id(r)))
                .collect::<Vec<_>>(),
        ),
        HistoryRecord::Conflict(c) => {
            let origin = match c.origin {
                ConflictOrigin::UndoRun => spec::ORIGIN_UNDO_RUN,
                ConflictOrigin::Merge => spec::ORIGIN_MERGE,
                ConflictOrigin::Rebase => spec::ORIGIN_REBASE,
            };
            spec::conflict(origin, &side(&c.base), &side(&c.current), &side(&c.other))
        }
        HistoryRecord::Stored(s) => spec::stored_record(
            &s.payload,
            sig_alg_id(s.signature.alg()),
            s.signature.bytes(),
        ),
        HistoryRecord::PublicKey(f) => {
            spec::public_key_file(sig_alg_id(f.key.alg()), &key_bytes(&f.key))
        }
    }
}

/// The domain tag the spec gives each format.
fn spec_tag(r: &HistoryRecord) -> &'static str {
    match r {
        HistoryRecord::Tree(_) => spec::TAG_TREE,
        HistoryRecord::Change(_) => spec::TAG_CHANGE,
        HistoryRecord::View(_) => spec::TAG_VIEW,
        HistoryRecord::Conflict(_) => spec::TAG_CONFLICT,
        HistoryRecord::Stored(_) => spec::TAG_STORED_RECORD,
        HistoryRecord::PublicKey(_) => spec::TAG_PUBLIC_KEY,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(256)))]

    // Feature: m2-local-daily-driver, Property 2: M2 encodings match the reference encoder
    #[test]
    fn prop_2_m2_encodings_match_the_reference_encoder(record in history_record()) {
        let bytes = record.encode();
        let expected = spec_encoding(&record);
        prop_assert_eq!(
            reference::hash::lower_hex(&bytes),
            reference::hash::lower_hex(&expected)
        );
        let mut tag = spec_tag(&record).as_bytes().to_vec();
        tag.push(0);
        prop_assert!(bytes.starts_with(&tag));
        prop_assert_eq!(record.tag_name(), spec_tag(&record));
    }
}
