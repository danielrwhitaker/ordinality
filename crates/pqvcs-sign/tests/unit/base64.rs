use pqvcs_sign::base64::{
    decode_standard_whitespace, decode_url, encode_standard, encode_standard_wrapped,
};

#[test]
fn standard_round_trip() {
    for sample in [
        &b""[..],
        b"f",
        b"fo",
        b"foo",
        b"foob",
        b"fooba",
        b"foobar",
        b"\x00\xff\x80\x7fhello world!",
    ] {
        let enc = encode_standard(sample);
        let dec = decode_standard_whitespace(&enc).unwrap();
        assert_eq!(dec, sample);
    }
    assert_eq!(encode_standard(b"foobar"), "Zm9vYmFy");
    assert_eq!(encode_standard(b"fooba"), "Zm9vYmE=");
    assert_eq!(encode_standard(b"foob"), "Zm9vYg==");
}

#[test]
fn wrapped_and_url_decode() {
    let data = vec![0xab; 100];
    let wrapped = encode_standard_wrapped(&data, 64);
    assert!(wrapped.contains('\n'));
    assert_eq!(decode_standard_whitespace(&wrapped).unwrap(), data);
    assert_eq!(decode_url("Zm9vYmFy").unwrap(), b"foobar");
    assert_eq!(decode_url("Zm9vYg").unwrap(), b"foob");
    assert_eq!(decode_url("_-8").unwrap(), vec![0xff, 0xef]);
}
