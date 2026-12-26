use pqvcs_cli_engine::commands::apply_core::binary::apply_git_delta;
use pqvcs_cli_engine::commands::apply_core::binary::inflate_zlib;
use pqvcs_cli_engine::commands::apply_core::binary::MAX_BINARY_PATCH_BYTES;
#[test]
fn decodes_git_binary_literal_block() {
    // Real `git diff --binary` output for creating a 4-byte file: 0x00 0x01 0x02 0x03
    // Let's verify using a stored zlib block encoded in base85:
    // raw = [0x00, 0x01, 0x02, 0x03]
    // zlib stored block: 78 01 01 04 00 fb ff 00 01 02 03 + adler32([0,1,2,3])
    // s1 = 1+0+1+2+3 = 7; s2 = 1+2+4+7 = 14 (0x000e) -> adler32 = 0x000e0007
    let zlib_bytes: Vec<u8> = vec![
        0x78, 0x01, 0x01, 0x04, 0x00, 0xfb, 0xff, 0x00, 0x01, 0x02, 0x03, 0x00, 0x0e, 0x00, 0x07,
    ];
    let decompressed = inflate_zlib(&zlib_bytes, MAX_BINARY_PATCH_BYTES).unwrap();
    assert_eq!(decompressed, vec![0x00, 0x01, 0x02, 0x03]);
}

#[test]
fn rejects_corrupt_adler32_and_oversized_output() {
    let bad_adler: Vec<u8> = vec![
        0x78, 0x01, 0x01, 0x04, 0x00, 0xfb, 0xff, 0x00, 0x01, 0x02, 0x03, 0x00, 0x0e, 0x00, 0x08,
    ];
    let err = inflate_zlib(&bad_adler, MAX_BINARY_PATCH_BYTES).unwrap_err();
    assert!(err.to_string().contains("Adler-32"), "{err}");

    let good: Vec<u8> = vec![
        0x78, 0x01, 0x01, 0x04, 0x00, 0xfb, 0xff, 0x00, 0x01, 0x02, 0x03, 0x00, 0x0e, 0x00, 0x07,
    ];
    let err = inflate_zlib(&good, 2).unwrap_err();
    assert!(err.to_string().contains("exceeds limit"), "{err}");
}

#[test]
fn applies_git_delta_copy_and_insert() {
    let base = b"hello world!";
    // base_size = 12 (0x0c)
    // result_size = 13 (0x0d)
    // copy offset=0, size=6 ("hello ") -> cmd = 0x80 | 0x10 = 0x90, size_lo = 6
    // insert 6 bytes ("rusty ") -> cmd = 0x06, b"rusty "
    // copy offset=11, size=1 ("!") -> cmd = 0x80 | 0x01 | 0x10 = 0x91, off=11, size=1
    let mut delta = vec![0x0c, 0x0d, 0x90, 0x06, 0x06];
    delta.extend_from_slice(b"rusty ");
    delta.extend_from_slice(&[0x91, 11, 1]);
    let result = apply_git_delta(base, &delta, MAX_BINARY_PATCH_BYTES).unwrap();
    assert_eq!(result, b"hello rusty !");
}
