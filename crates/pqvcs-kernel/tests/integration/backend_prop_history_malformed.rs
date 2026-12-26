//! Malformed M2 input (M2 design.md, "Correctness Properties").
//!
//! Malformed records are built with the reference encoder, so the kernel's
//! encoder, which refuses them, isn't needed to make them.

use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::spec_records::alg_name;
use pqvcs_kernel_test_support::strategies;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, Change, Conflict, Tree, View};
use pqvcs_kernel::DecodeError;
use proptest::prelude::*;
use reference::encoding::{object_id, Field};
use reference::history as spec;
use strategies::{
    alias_name, entry_name, hash_algorithm, history_record, invalid_entry_name, object_id_for,
};

fn id(id: &ObjectId) -> Vec<Field> {
    object_id(alg_name(id.alg()), id.digest())
}

fn is_invalid_value<T: std::fmt::Debug>(r: Result<T, DecodeError>) -> bool {
    matches!(r, Err(DecodeError::InvalidValue { .. }))
}

/// One way to break a record that is otherwise well formed.
#[derive(Debug, Clone)]
enum Breakage {
    /// A Tree whose entries are in descending order (two distinct names).
    TreeUnsorted,
    /// A Tree with the same name twice.
    TreeRepeated,
    /// A Tree with one entry whose name breaks a rule.
    TreeBadName(Vec<u8>),
    /// A Tree entry with kind 0 or above 6.
    TreeBadKind(u64),
    /// A View whose branches are in descending order.
    ViewUnsorted,
    /// A View with the same branch name twice.
    ViewRepeated,
    /// A Change whose Change_ID isn't 16 bytes.
    ChangeIdLength(usize),
    /// A Conflict with an origin other than 1.
    ConflictOrigin(u64),
    /// A Conflict side with kind 0 and an Object_ID.
    SideAbsentWithId(usize),
    /// A Conflict side with a non-zero kind and no Object_ID.
    SideKindWithoutId(usize, u64),
    /// A Conflict side of kind 5, or of an undefined kind, with an Object_ID.
    SideBadKind(usize, u64),
}

fn breakage() -> impl Strategy<Value = Breakage> {
    prop_oneof![
        Just(Breakage::TreeUnsorted),
        Just(Breakage::TreeRepeated),
        invalid_entry_name().prop_map(Breakage::TreeBadName),
        prop_oneof![Just(0u64), 7u64..].prop_map(Breakage::TreeBadKind),
        Just(Breakage::ViewUnsorted),
        Just(Breakage::ViewRepeated),
        prop_oneof![0usize..16, 17usize..40].prop_map(Breakage::ChangeIdLength),
        prop_oneof![Just(0u64), 4u64..].prop_map(Breakage::ConflictOrigin),
        (0usize..3).prop_map(Breakage::SideAbsentWithId),
        (0usize..3, 1u64..=5).prop_map(|(i, k)| Breakage::SideKindWithoutId(i, k)),
        (0usize..3, prop_oneof![Just(5u64), 7u64..]).prop_map(|(i, k)| Breakage::SideBadKind(i, k)),
    ]
}

/// A check that a decoder rejects bytes with an invalid-value error.
type Rejects = fn(&[u8]) -> bool;

/// The malformed encoding and the decoder that must reject it.
fn build(b: &Breakage, names: &(Vec<u8>, Vec<u8>), ids: &[ObjectId; 3]) -> (Vec<u8>, Rejects) {
    let (lo, hi) = if names.0 < names.1 {
        (names.0.clone(), names.1.clone())
    } else {
        (names.1.clone(), names.0.clone())
    };
    let entry = |name: &[u8], kind: u64| spec::Entry {
        name: name.to_vec(),
        kind,
        target: id(&ids[0]),
    };
    let tree: Rejects = |b| is_invalid_value(Tree::decode(b));
    let view: Rejects = |b| is_invalid_value(View::decode(b));
    let change: Rejects = |b| is_invalid_value(Change::decode(b));
    let conflict: Rejects = |b| is_invalid_value(Conflict::decode(b));
    let good_side = spec::Side {
        kind: spec::KIND_FILE,
        target: id(&ids[1]),
    };
    let sides_with = |i: usize, bad: spec::Side| {
        let mut sides = [good_side.clone(), spec::Side::absent(), good_side.clone()];
        sides[i] = bad;
        spec::conflict(spec::ORIGIN_UNDO_RUN, &sides[0], &sides[1], &sides[2])
    };
    match b {
        Breakage::TreeUnsorted => (spec::tree_in_order(&[entry(&hi, 1), entry(&lo, 1)]), tree),
        Breakage::TreeRepeated => (spec::tree_in_order(&[entry(&lo, 1), entry(&lo, 2)]), tree),
        Breakage::TreeBadName(name) => (spec::tree(&[entry(&lo, 1), entry(name, 1)]), tree),
        Breakage::TreeBadKind(k) => (spec::tree(&[entry(&lo, *k)]), tree),
        Breakage::ViewUnsorted => (
            spec::view_in_order(&id(&ids[0]), &[(hi, id(&ids[1])), (lo, id(&ids[2]))]),
            view,
        ),
        Breakage::ViewRepeated => (
            spec::view_in_order(
                &id(&ids[0]),
                &[(lo.clone(), id(&ids[1])), (lo, id(&ids[2]))],
            ),
            view,
        ),
        Breakage::ChangeIdLength(n) => (
            spec::change(&vec![7; *n], &[id(&ids[0])], &[], &id(&ids[1]), b"d", 1),
            change,
        ),
        Breakage::ConflictOrigin(o) => (
            spec::conflict(*o, &good_side, &good_side, &spec::Side::absent()),
            conflict,
        ),
        Breakage::SideAbsentWithId(i) => (
            sides_with(
                *i,
                spec::Side {
                    kind: spec::KIND_ABSENT,
                    target: id(&ids[2]),
                },
            ),
            conflict,
        ),
        Breakage::SideKindWithoutId(i, k) => (
            sides_with(
                *i,
                spec::Side {
                    kind: *k,
                    target: spec::absent_id(),
                },
            ),
            conflict,
        ),
        Breakage::SideBadKind(i, k) => (
            sides_with(
                *i,
                spec::Side {
                    kind: *k,
                    target: id(&ids[2]),
                },
            ),
            conflict,
        ),
    }
}

fn three_ids() -> impl Strategy<Value = [ObjectId; 3]> {
    hash_algorithm().prop_flat_map(|alg| {
        (object_id_for(alg), object_id_for(alg), object_id_for(alg)).prop_map(|(a, b, c)| [a, b, c])
    })
}

/// Any byte string that might be a name: arbitrary bytes, valid names,
/// invalid names and aliases.
fn any_name() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        2 => prop::collection::vec(any::<u8>(), 0..300),
        1 => "[ .sSoOrRgGiItT~0-9ſı]{0,8}".prop_map(String::into_bytes),
        1 => entry_name(),
        1 => invalid_entry_name(),
        2 => alias_name(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(256)))]

    // Feature: m2-local-daily-driver, Property 3: Malformed M2 input produces the specific error
    #[test]
    fn prop_3_malformed_m2_input_produces_the_specific_error(
        record in history_record(),
        suffix in prop::collection::vec(any::<u8>(), 1..16),
        cut in any::<prop::sample::Index>(),
        broken in breakage(),
        names in (entry_name(), entry_name()).prop_filter("distinct", |(a, b)| a != b),
        ids in three_ids(),
        name in any_name(),
    ) {
        // Framing: trailing bytes, and every strict prefix.
        let bytes = record.encode();
        let longer = [&bytes[..], &suffix].concat();
        prop_assert_eq!(record.decode_same_type(&longer).unwrap_err(), DecodeError::TrailingBytes);
        let n = cut.index(bytes.len());
        let err = record.decode_same_type(&bytes[..n]).unwrap_err();
        prop_assert!(
            matches!(
                err,
                DecodeError::Truncated | DecodeError::LengthExceedsInput | DecodeError::CountExceedsInput
            ),
            "prefix of {} of {} bytes gave {:?}", n, bytes.len(), err
        );

        // Values the format doesn't allow.
        let (malformed, rejects) = build(&broken, &names, &ids);
        prop_assert!(rejects(&malformed), "{:?} was not an invalid value", broken);

        // The name rules agree with the reference predicate on any bytes.
        prop_assert_eq!(
            check_entry_name(&name).is_ok(),
            spec::name_is_valid(&name),
            "name {:?}", name.escape_ascii().to_string()
        );
    }
}
