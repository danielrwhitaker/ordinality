//! Property tests for canonical encoding and Object_IDs (design.md Properties 1, 2, 3 and 5).

use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::spec_records;
use pqvcs_kernel_test_support::strategies;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::{ActionRecord, LocalOperationRecord, Payload};
use pqvcs_kernel::{DecodeError, KernelError};
use proptest::prelude::*;
use reference::encoding::{self as spec, Field};
use reference::keys as spec_keys;
use strategies::{
    action_payload, any_record, hash_algorithm, local_operation_record, non_empty_bytes, object_id,
    payload_of, tag_index, Record, Value,
};

/// Encoding properties are cheap, so they run 256 cases.
fn cheap() -> ProptestConfig {
    ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(256))
}

fn spec_object_id(id: &ObjectId) -> Vec<Field> {
    spec::object_id(spec_records::alg_name(id.alg()), id.digest())
}

/// Translates a generated field into the reference model's vocabulary.
fn to_spec(v: &Value) -> Vec<Field> {
    match v {
        Value::Bytes(b) => vec![Field::Bytes(b.clone())],
        Value::U64(n) => vec![Field::U64(*n)],
        Value::Absent => vec![Field::Absent],
        Value::Id(id) => spec_object_id(id),
        Value::List(items) => vec![Field::List(
            items
                .iter()
                .map(|item| item.iter().flat_map(to_spec).collect())
                .collect(),
        )],
    }
}

/// The tag and fields of a record, in the order design.md's Data Models gives.
fn spec_record(r: &Record) -> (&'static str, Vec<Field>) {
    match r {
        Record::Generic(g) => (
            spec::TAGS[g.tag_index],
            g.fields.iter().flat_map(to_spec).collect(),
        ),
        Record::Blob(b) => ("pqvcs/blob/v1", vec![Field::Bytes(b.content.clone())]),
        Record::Chunk(c) => ("pqvcs/chunk/v1", vec![Field::Bytes(c.content.clone())]),
        Record::Manifest(m) => (
            "pqvcs/manifest/v1",
            vec![
                Field::Bytes(m.chunker_id.as_bytes().to_vec()),
                Field::U64(m.params.min.into()),
                Field::U64(m.params.avg.into()),
                Field::U64(m.params.max.into()),
                Field::U64(m.params.normalization.into()),
                Field::U64(m.total_length),
                Field::List(
                    m.chunks
                        .iter()
                        .map(|(id, len)| {
                            let mut item = spec_object_id(id);
                            item.push(Field::U64(*len));
                            item
                        })
                        .collect(),
                ),
            ],
        ),
        Record::Action(p) => {
            let mut f = spec_records::header(&p.header);
            f.extend(spec_records::action(&p.record));
            ("pqvcs/action/v1", f)
        }
        Record::Identity(p) => signed(
            "pqvcs/identity/v1",
            &p.header,
            spec_records::identity(&p.record),
        ),
        Record::Approval(p) => signed(
            "pqvcs/approval/v1",
            &p.header,
            spec_records::approval(&p.record),
        ),
        Record::Delegation(p) => signed(
            "pqvcs/delegation/v1",
            &p.header,
            spec_records::delegation(&p.record),
        ),
        Record::LocalOp(p) => signed(
            "pqvcs/localop/v1",
            &p.header,
            spec_records::local_operation(&p.record),
        ),
        Record::LogKeyCertificate(c) => {
            let pk = &c.log_public_key;
            let alg = spec_records::sig_alg_id(pk.alg());
            // The certificate's profile is the profile of the key's algorithm.
            let profile = if alg == spec_keys::ALG_STRICT {
                spec_keys::PROFILE_STRICT
            } else {
                spec_keys::PROFILE_DEFAULT
            };
            (
                "pqvcs/logkeycert/v1",
                spec::log_key_cert_fields(
                    alg,
                    profile,
                    pk.mldsa(),
                    pk.ecdsa().unwrap_or_default(),
                    c.not_before,
                    c.not_after,
                    c.root_key_id.as_bytes(),
                ),
            )
        }
        Record::StoredEntry(e) => (
            "pqvcs/storedentry/v1",
            spec::stored_entry_fields(
                &e.envelope,
                &e.payload,
                spec_records::sig_alg_id(e.signature.alg()),
                e.signature.bytes(),
            ),
        ),
        Record::Envelope(e) => (
            "pqvcs/envelope/v1",
            spec::envelope_fields(
                e.index,
                &e.prev_entry_hash,
                &e.entry_id,
                &e.sig_hash,
                e.server_time,
                e.identity_position,
                e.merge_record.as_deref(),
            ),
        ),
        Record::Checkpoint(p) => signed(
            "pqvcs/checkpoint/v1",
            &p.header,
            spec::checkpoint_fields(
                &p.record.log_id,
                p.record.tree_size,
                &p.record.root_hash,
                p.record.time,
                p.record.log_key_id.as_bytes(),
            ),
        ),
    }
}

/// A signed record's tag and fields: the header, then the record's fields.
fn signed(
    tag: &'static str,
    header: &pqvcs_kernel::record::SignedHeader,
    body: Vec<Field>,
) -> (&'static str, Vec<Field>) {
    let mut f = spec_records::header(header);
    f.extend(body);
    (tag, f)
}

proptest! {
    #![proptest_config(cheap())]

    // Feature: m1-trust-kernel, Property 1: Canonical round trip
    #[test]
    fn prop_1_canonical_round_trip(record in any_record(), id in object_id()) {
        let encoded = record.encode();
        prop_assert_eq!(record.decode_same_type(&encoded), Ok(record));
        prop_assert_eq!(ObjectId::parse(&id.render()).ok(), Some(id));
    }

    // Feature: m1-trust-kernel, Property 2: Encoding matches the reference encoder
    #[test]
    fn prop_2_encoding_matches_reference(record in any_record()) {
        let (tag, fields) = spec_record(&record);
        let expected = spec::encode_record(tag, &fields);
        let actual = record.encode();
        prop_assert_eq!(&actual, &expected);
        prop_assert!(actual.starts_with(&spec_records::tag_prefix(tag)));
    }

    // Feature: m1-trust-kernel, Property 3: Malformed input produces the specific error
    #[test]
    fn prop_3_malformed_input_produces_the_specific_error(
        record in any_record(),
        suffix in prop::collection::vec(any::<u8>(), 1..16),
        cut in any::<prop::sample::Index>(),
        bad_tag in undefined_tag(),
        bad_alg in "[^:]{0,12}".prop_filter("supported name", |s| s != "sha384" && s != "sha512"),
        digest in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let e = record.encode();

        // Trailing bytes.
        let mut longer = e.clone();
        longer.extend_from_slice(&suffix);
        prop_assert_eq!(record.decode_same_type(&longer), Err(DecodeError::TrailingBytes));

        // Any strict prefix is a truncation error.
        let n = cut.index(e.len());
        let err = record.decode_same_type(&e[..n]).unwrap_err();
        prop_assert!(
            matches!(
                err,
                DecodeError::Truncated
                    | DecodeError::LengthExceedsInput
                    | DecodeError::CountExceedsInput
            ),
            "prefix of {} of {} bytes gave {:?}", n, e.len(), err
        );

        // A tag or version the kernel doesn't define, followed by the same body.
        let (tag, _) = spec_record(&record);
        let mut unknown = bad_tag.clone();
        unknown.push(0);
        unknown.extend_from_slice(&e[tag.len() + 1..]);
        prop_assert_eq!(
            record.decode_same_type(&unknown),
            Err(DecodeError::UnknownRecord { tag: bad_tag })
        );

        // An unsupported algorithm name in an Object_ID.
        let text = format!("{bad_alg}:{}", hex::encode(&digest));
        prop_assert!(
            matches!(ObjectId::parse(&text), Err(KernelError::UnsupportedAlgorithm(ref s)) if *s == bad_alg),
            "{}", text
        );
    }

    // Feature: m1-trust-kernel, Property 3: Malformed input produces the specific error
    #[test]
    fn prop_3_agent_fields_appear_together_or_not_at_all(
        action in action_payload(),
        op in payload_of(local_operation_record()),
        value in non_empty_bytes(),
        keep_delegation in any::<bool>(),
    ) {
        // Exactly one of the delegation Entry_ID and agent run ID (Requirements 8.7, 12.7).
        let one_of = || if keep_delegation { (Some(value.clone()), None) } else { (None, Some(value.clone())) };
        let expected = Some(DecodeError::InvalidValue { field: "agent run" });
        let mut action = action;
        (action.record.delegation, action.record.agent_run) = one_of();
        prop_assert!(matches!(action.encode(), Err(KernelError::InvalidParams(_))));
        let mut action_fields = spec_records::header(&action.header);
        action_fields.extend(spec_records::action(&action.record));
        let action_bytes = spec::encode_record("pqvcs/action/v1", &action_fields);
        prop_assert_eq!(Payload::<ActionRecord>::decode(&action_bytes).err(), expected.clone());

        let mut op = op;
        (op.record.delegation, op.record.agent_run) = one_of();
        prop_assert!(matches!(op.encode(), Err(KernelError::InvalidParams(_))));
        let mut op_fields = spec_records::header(&op.header);
        op_fields.extend(spec_records::local_operation(&op.record));
        let op_bytes = spec::encode_record("pqvcs/localop/v1", &op_fields);
        prop_assert_eq!(Payload::<LocalOperationRecord>::decode(&op_bytes).err(), expected);
    }

    // Feature: m1-trust-kernel, Property 5: Object IDs match the reference computation
    #[test]
    fn prop_5_object_ids_match_reference(record in any_record(), alg in hash_algorithm()) {
        let (tag, fields) = spec_record(&record);
        let spec_encoding = spec::encode_record(tag, &fields);
        prop_assert!(spec_encoding.starts_with(&spec_records::tag_prefix(tag)));

        let expected = reference::hash::object_id_text(spec_records::alg_name(alg), &spec_encoding);
        let id = record.object_id(alg);
        prop_assert_eq!(id.alg(), alg);
        prop_assert_eq!(id.render(), expected);
    }
}

/// A zero-free tag the kernel doesn't define: either a defined record type with
/// another version, or an arbitrary short string. At most 64 bytes, so the
/// whole tag is reported in the error.
fn undefined_tag() -> impl Strategy<Value = Vec<u8>> {
    let other_version = (tag_index(), 0u32..10_000)
        .prop_filter("defined version", |(_, v)| *v != 1)
        .prop_map(|(i, v)| {
            let name = spec::TAGS[i];
            let stem = &name[..name.rfind('v').unwrap()];
            format!("{stem}v{v}").into_bytes()
        });
    let arbitrary = prop::collection::vec(1u8..=255, 0..64).prop_filter("defined tag", |t| {
        !spec::TAGS.iter().any(|d| d.as_bytes() == t)
    });
    prop_oneof![other_version, arbitrary]
}
