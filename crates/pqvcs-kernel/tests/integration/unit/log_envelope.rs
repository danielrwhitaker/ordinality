use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::{DecodeError, PrimitiveError};
use pqvcs_kernel::log::ServerEnvelope;

#[test]
fn layout_and_round_trip() {
    let env = ServerEnvelope {
        index: 3,
        prev_entry_hash: vec![1; 48],
        entry_id: vec![2; 48],
        sig_hash: vec![3; 48],
        server_time: 0x0102,
        identity_position: 7,
        merge_record: None,
    };
    let mut expected = b"pqvcs/envelope/v1\0".to_vec();
    expected.extend_from_slice(&3u64.to_be_bytes());
    for fill in [1u8, 2, 3] {
        expected.extend_from_slice(&[0, 0, 0, 48]);
        expected.extend_from_slice(&[fill; 48]);
    }
    expected.extend_from_slice(&0x0102u64.to_be_bytes());
    expected.extend_from_slice(&7u64.to_be_bytes());
    expected.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(env.encode().unwrap(), expected);
    assert_eq!(ServerEnvelope::decode(&expected).unwrap(), env);

    let merged = ServerEnvelope {
        merge_record: Some(b"m".to_vec()),
        ..env
    };
    assert_eq!(
        ServerEnvelope::decode(&merged.encode().unwrap()).unwrap(),
        merged
    );
}

#[test]
fn decoding_rejects_bad_input() {
    let good = ServerEnvelope {
        index: 0,
        prev_entry_hash: vec![0; 48],
        entry_id: vec![5; 48],
        sig_hash: vec![6; 48],
        server_time: 1,
        identity_position: 0,
        merge_record: None,
    }
    .encode()
    .unwrap();
    for n in 0..good.len() {
        assert!(
            matches!(
                ServerEnvelope::decode(&good[..n]),
                Err(DecodeError::Truncated
                    | DecodeError::LengthExceedsInput
                    | DecodeError::CountExceedsInput)
            ),
            "prefix of {n} bytes"
        );
    }
    let mut longer = good;
    longer.push(0);
    assert_eq!(
        ServerEnvelope::decode(&longer),
        Err(DecodeError::TrailingBytes)
    );
}

#[test]
fn empty_merge_record_is_refused() {
    let env = ServerEnvelope {
        index: 0,
        prev_entry_hash: vec![0; 48],
        entry_id: vec![5; 48],
        sig_hash: vec![6; 48],
        server_time: 1,
        identity_position: 0,
        merge_record: Some(vec![]),
    };
    assert!(matches!(
        env.encode(),
        Err(PrimitiveError::InvalidParams(_))
    ));
}
