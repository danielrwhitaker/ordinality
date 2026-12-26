use pqvcs_sign::rfc3161::parse_generalized_time;
use pqvcs_sign::rfc3161::validate_rfc3161_der;

#[test]
fn generalized_time_parses_epoch_and_known_date() {
    assert_eq!(parse_generalized_time(b"19700101000000Z").unwrap(), 0);
    assert_eq!(
        parse_generalized_time(b"20260101000000Z").unwrap(),
        1_767_225_600
    );
    assert_eq!(
        parse_generalized_time(b"20260101000000.500Z").unwrap(),
        1_767_225_600
    );
    assert!(parse_generalized_time(b"20260101000000").is_err());
}

#[test]
fn minimal_garbage_sequence_is_rejected() {
    assert!(validate_rfc3161_der(&[0x30, 0x02, 0x05, 0x00]).is_err());
}
