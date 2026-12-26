use pqvcs_kernel::crypto::{SigAlgorithm, Signature};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::error::DecodeError;
use pqvcs_kernel::log::StoredEntry;

pub(crate) fn entry(i: u8) -> StoredEntry {
    let n = usize::from(i);
    StoredEntry {
        envelope: vec![i; 20 + n],
        payload: vec![i.wrapping_add(1); 40 + 3 * n],
        signature: Signature::new(
            if i.is_multiple_of(2) {
                SigAlgorithm::MlDsa87
            } else {
                SigAlgorithm::InterimMlDsa87EcdsaP384
            },
            vec![i.wrapping_add(2); 10 + n],
        ),
    }
}

#[test]
fn layout() {
    let e = StoredEntry {
        envelope: b"env".to_vec(),
        payload: b"pay".to_vec(),
        signature: Signature::new(SigAlgorithm::MlDsa87, b"sig!".to_vec()),
    };
    let mut expected = b"pqvcs/storedentry/v1\0".to_vec();
    for field in [&b"env"[..], b"pay", b"ML-DSA-87", b"sig!"] {
        expected.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        expected.extend_from_slice(field);
    }
    assert_eq!(e.encode().unwrap(), expected);
    assert_eq!(StoredEntry::decode(&expected).unwrap(), e);
}

#[test]
fn empty_fields_round_trip() {
    let e = StoredEntry {
        envelope: Vec::new(),
        payload: Vec::new(),
        signature: Signature::new(SigAlgorithm::CompositeMlDsa87EcdsaP384, Vec::new()),
    };
    assert_eq!(StoredEntry::decode(&e.encode().unwrap()).unwrap(), e);
}

#[test]
fn decoding_rejects_bad_input() {
    let good = entry(3).encode().unwrap();
    for n in 0..good.len() {
        assert!(
            matches!(
                StoredEntry::decode(&good[..n]),
                Err(DecodeError::Truncated
                    | DecodeError::LengthExceedsInput
                    | DecodeError::CountExceedsInput)
            ),
            "prefix of {n} bytes"
        );
    }
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(
        StoredEntry::decode(&longer),
        Err(DecodeError::TrailingBytes)
    );
    let mut e = Encoder::new(DomainTag::STORED_ENTRY);
    e.bytes(b"env");
    e.bytes(b"pay");
    e.bytes(b"ML-DSA-65");
    e.bytes(b"sig");
    assert_eq!(
        StoredEntry::decode(&e.finish().unwrap()),
        Err(DecodeError::InvalidValue {
            field: "signature algorithm id"
        })
    );
    let mut other = good;
    other[0] = b'x';
    assert!(matches!(
        StoredEntry::decode(&other),
        Err(DecodeError::UnknownRecord { .. })
    ));
}
