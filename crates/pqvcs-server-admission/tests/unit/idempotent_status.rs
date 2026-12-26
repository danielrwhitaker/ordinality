use pqvcs_server_admission::idempotent_status::InstalledGroupPin;
use pqvcs_server_admission::idempotent_status::{
    decode_group_pin, decode_outcome_record, decode_status_link, encode_group_pin,
    encode_outcome_record, encode_status_link, StoredOutcomeFields, StoredStatusLink,
};
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::MAX_RECORD_BYTES;
use pqvcs_server_governance::request_index::{RequestScope, RequestToken};
use pqvcs_server_ops::group_boundary::Tuple;

fn scope(fill: u8) -> RequestScope {
    RequestScope::new(
        [fill; 16],
        [fill.wrapping_add(1); 16],
        [fill.wrapping_add(2); 16],
    )
}

fn tuple(count: u64, end: u64, fill: u8) -> Tuple {
    Tuple {
        count,
        end,
        root: vec![fill; 48],
    }
}

fn pin() -> InstalledGroupPin {
    InstalledGroupPin {
        descriptor: pqvcs_server_ops::group_boundary::Descriptor {
            old: tuple(1, 24, 1),
            new: tuple(3, 72, 2),
            deny_generation: 7,
        },
        additional_checkpoints: vec![tuple(2, 48, 3)],
        install_binding: Some(b"install-binding".to_vec()),
    }
}

fn fields() -> StoredOutcomeFields {
    StoredOutcomeFields {
        scope: scope(9),
        token: RequestToken::from_u64(44),
        payload_digest: Digest48::from_array([5; 48]),
        signed_intent_digest: Digest48::from_array([6; 48]),
        group: pin(),
        response_bytes: b"exact internal response".to_vec(),
    }
}

// Feature: m4-server-core, Property AT-08/AT-C08: idempotent status codecs are exact
#[test]
fn status_positive_group_pin_record_and_link_roundtrip_are_exact() {
    let pin = pin();
    let encoded_pin = encode_group_pin(&pin).expect("encode pin");
    assert_eq!(decode_group_pin(&encoded_pin).expect("decode pin"), pin);

    let fields = fields();
    let encoded = encode_outcome_record(&fields).expect("encode record");
    let decoded = decode_outcome_record(&encoded, MAX_RECORD_BYTES).expect("decode record");
    assert_eq!(decoded, fields);

    let link = StoredStatusLink {
        scope: fields.scope,
        token: fields.token,
        payload_digest: fields.payload_digest,
        record_digest: Digest48::from_array([7; 48]),
    };
    let encoded_link = encode_status_link(link).expect("encode link");
    assert_eq!(
        decode_status_link(&encoded_link).expect("decode link"),
        link
    );
}

// Feature: m4-server-core, Property AT-C08: corrupt status codecs fail closed
#[test]
fn status_negative_mutated_record_and_link_are_refused() {
    let encoded = encode_outcome_record(&fields()).expect("encode record");
    let mut bad_tag = encoded.clone();
    if let Some(byte) = bad_tag.get_mut(0) {
        *byte = byte.wrapping_add(1);
    }
    assert!(decode_outcome_record(&bad_tag, MAX_RECORD_BYTES).is_err());
    assert!(
        decode_outcome_record(
            encoded
                .get(..encoded.len().saturating_sub(1))
                .expect("nonempty test record"),
            MAX_RECORD_BYTES
        )
        .is_err(),
        "truncated record must be refused"
    );
    let mut trailing_record = encoded.clone();
    trailing_record.push(0);
    assert!(decode_outcome_record(&trailing_record, MAX_RECORD_BYTES).is_err());

    let link = StoredStatusLink {
        scope: scope(1),
        token: RequestToken::from_u64(2),
        payload_digest: Digest48::from_array([3; 48]),
        record_digest: Digest48::from_array([4; 48]),
    };
    let mut trailing = encode_status_link(link).expect("encode link");
    trailing.push(0);
    assert!(decode_status_link(&trailing).is_err());
}

// Feature: m4-server-core, Property AT-C08: absent install binding and empty response remain distinct
#[test]
fn status_positive_none_install_binding_roundtrips_and_empty_response_is_invalid() {
    let mut pin = pin();
    pin.install_binding = None;
    let encoded_pin = encode_group_pin(&pin).expect("encode pin");
    assert_eq!(decode_group_pin(&encoded_pin).expect("decode pin"), pin);

    let mut fields = fields();
    fields.response_bytes.clear();
    let encoded = encode_outcome_record(&fields).expect("encode record");
    assert!(decode_outcome_record(&encoded, MAX_RECORD_BYTES).is_err());
}
