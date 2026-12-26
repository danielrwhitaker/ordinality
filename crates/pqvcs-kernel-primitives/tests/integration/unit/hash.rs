use pqvcs_kernel_primitives::encoding::{Decoder, Encoder};
use pqvcs_kernel_primitives::error::{DecodeError, PrimitiveError};
use pqvcs_kernel_primitives::hash::{HashAlgorithm, ObjectId};
use std::io::{self, Read};

use pqvcs_kernel_primitives::encoding::DomainTag;

// FIPS 180-2 appendix examples for "abc".
const SHA384_ABC: &str = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                          8086072ba1e7cc2358baeca134c825a7";
const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                          2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

/// `sha384sum` and `sha512sum` (GNU coreutils) output for fixed inputs.
/// `pattern` is 196,609 bytes (three 64 KiB chunks and one byte) with
/// byte `i` equal to `i % 251`.
const SUMS: [(&str, &str, &str); 3] = [
    (
        "empty",
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da\
         274edebfe76f65fbd51ad2f14898b95b",
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
         47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    ),
    ("abc", SHA384_ABC, SHA512_ABC),
    (
        "pattern",
        "ae3e67ad1e709b3a851ad6ffc750983803e5cea50e9e2215c418bd7a1557bf99\
         7af911e6b9bbd3dfae05cb90487803c5",
        "170d52ee209d728750326fb810dc25e91ea9a1d0d7c6dc1c3b38f642032c5d7f\
         4cabdfa35b248f7b2b35723b309be6eac1bf29d72ce3ca2fa7751f31faba1c50",
    ),
];

fn sum_input(name: &str) -> Vec<u8> {
    match name {
        "empty" => Vec::new(),
        "abc" => b"abc".to_vec(),
        _ => (0..196_609u32).map(|i| (i % 251) as u8).collect(),
    }
}

#[test]
fn digest_reader_matches_sha384sum_and_sha512sum() {
    for (name, sha384, sha512) in SUMS {
        let input = sum_input(name);
        for (alg, expected) in [
            (HashAlgorithm::Sha384, sha384),
            (HashAlgorithm::Sha512, sha512),
        ] {
            let (d, n) = alg.digest_reader(&mut input.as_slice()).unwrap();
            assert_eq!(hex::encode(&d), expected, "{name} {alg:?}");
            assert_eq!(n, input.len() as u64);
            assert_eq!(alg.digest(&input), d);
        }
    }
}

/// Returns one byte per read, with an `Interrupted` error before each one,
/// then fails with `fail` if set.
struct Awkward<'a> {
    data: &'a [u8],
    interrupt_next: bool,
    fail: Option<io::ErrorKind>,
}

impl Read for Awkward<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.interrupt_next {
            self.interrupt_next = false;
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.interrupt_next = true;
        match self.data.split_first() {
            Some((b, rest)) => {
                buf[0] = *b;
                self.data = rest;
                Ok(1)
            }
            None => match self.fail {
                Some(kind) => Err(kind.into()),
                None => Ok(0),
            },
        }
    }
}

#[test]
fn digest_reader_retries_interrupted_reads_and_returns_other_errors() {
    let mut r = Awkward {
        data: b"abc",
        interrupt_next: true,
        fail: None,
    };
    let (d, n) = HashAlgorithm::Sha384.digest_reader(&mut r).unwrap();
    assert_eq!((hex::encode(d), n), (SHA384_ABC.to_owned(), 3));

    let mut r = Awkward {
        data: b"abc",
        interrupt_next: false,
        fail: Some(io::ErrorKind::PermissionDenied),
    };
    let err = HashAlgorithm::Sha512.digest_reader(&mut r).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn sha384_is_the_default() {
    assert_eq!(HashAlgorithm::default(), HashAlgorithm::Sha384);
}

#[test]
fn digests_match_fips_180_examples() {
    assert_eq!(
        hex::encode(HashAlgorithm::Sha384.digest(b"abc")),
        SHA384_ABC
    );
    assert_eq!(
        hex::encode(HashAlgorithm::Sha512.digest(b"abc")),
        SHA512_ABC
    );
}

#[test]
fn lengths_names_and_zero_hashes() {
    assert_eq!(HashAlgorithm::Sha384.len(), 48);
    assert_eq!(HashAlgorithm::Sha512.len(), 64);
    for alg in HashAlgorithm::ALL {
        assert_eq!(alg.digest(b"").len(), alg.len());
        assert_eq!(alg.zero(), vec![0; alg.len()]);
        assert_eq!(HashAlgorithm::from_name(alg.name().as_bytes()), Some(alg));
    }
    assert_eq!(HashAlgorithm::from_name(b"SHA384"), None);
    assert_eq!(HashAlgorithm::from_name(b"sha3-384"), None);
}

#[test]
fn render_and_parse() {
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"abc");
    assert_eq!(id.render(), format!("sha384:{SHA384_ABC}"));
    assert_eq!(ObjectId::parse(&id.render()).unwrap(), id);
    let id = ObjectId::of_encoded(HashAlgorithm::Sha512, b"abc");
    assert_eq!(id.render(), format!("sha512:{SHA512_ABC}"));
    assert_eq!(ObjectId::parse(&id.render()).unwrap(), id);
}

#[test]
fn parse_rejects_other_algorithms() {
    for s in [
        format!("sha256:{}", "00".repeat(32)),
        format!("sha3-384:{}", "00".repeat(48)),
        format!("SHA384:{}", "00".repeat(48)),
        format!(":{}", "00".repeat(48)),
        "md5:zz".to_owned(),
    ] {
        assert!(
            matches!(
                ObjectId::parse(&s),
                Err(PrimitiveError::UnsupportedAlgorithm(_))
            ),
            "{s}"
        );
    }
}

#[test]
fn parse_rejects_malformed_digests() {
    let upper = format!("sha384:{}", SHA384_ABC.to_uppercase());
    let short = format!("sha384:{}", &SHA384_ABC[..94]);
    let odd = format!("sha384:{}0", SHA384_ABC);
    let wrong_len = format!("sha512:{SHA384_ABC}");
    let not_hex = format!("sha384:{}", "zz".repeat(48));
    for s in [
        upper.as_str(),
        &short,
        &odd,
        &wrong_len,
        &not_hex,
        "sha384",
        "",
    ] {
        assert!(
            matches!(
                ObjectId::parse(s),
                Err(PrimitiveError::Decode(DecodeError::InvalidValue { .. }))
            ),
            "{s}"
        );
    }
}

#[test]
fn from_digest_checks_length() {
    assert!(ObjectId::from_digest(HashAlgorithm::Sha384, &[0; 48]).is_ok());
    assert!(ObjectId::from_digest(HashAlgorithm::Sha384, &[0; 64]).is_err());
    assert!(ObjectId::from_digest(HashAlgorithm::Sha512, &[0; 64]).is_ok());
}

#[test]
fn canonical_form_is_two_byte_strings() {
    let id = ObjectId::from_digest(HashAlgorithm::Sha384, &[7; 48]).unwrap();
    let mut e = Encoder::new(DomainTag::BLOB);
    id.encode_into(&mut e);
    let out = e.finish().unwrap();
    let expected = [
        b"pqvcs/blob/v1\0".as_slice(),
        &[0, 0, 0, 6],
        b"sha384",
        &[0, 0, 0, 48],
        &[7; 48],
    ]
    .concat();
    assert_eq!(out, expected);
    let mut d = Decoder::new(&out, DomainTag::BLOB).unwrap();
    assert_eq!(ObjectId::decode_from(&mut d).unwrap(), id);
    d.finish().unwrap();
}

#[test]
fn digest_slices_matches_contiguous_digest() {
    let pattern = sum_input("pattern");
    let cases: [&[&[u8]]; 5] = [
        &[],
        &[b""],
        &[b"abc"],
        &[b"a", b"", b"bc"],
        &[&pattern[..19], &pattern[19..65_536], &pattern[65_536..]],
    ];
    for alg in HashAlgorithm::ALL {
        for slices in cases {
            let contiguous: Vec<u8> = slices.iter().flat_map(|s| s.iter().copied()).collect();
            assert_eq!(alg.digest_slices(slices), alg.digest(&contiguous));
            assert_eq!(
                ObjectId::of_encoded_slices(alg, slices),
                ObjectId::of_encoded(alg, &contiguous)
            );
        }
    }
}

#[test]
fn decode_rejects_unknown_algorithm_and_wrong_length() {
    for (name, len) in [(&b"sha256"[..], 32usize), (b"sha384", 47), (b"sha512", 48)] {
        let mut e = Encoder::new(DomainTag::BLOB);
        e.bytes(name);
        e.bytes(&vec![0; len]);
        let out = e.finish().unwrap();
        let mut d = Decoder::new(&out, DomainTag::BLOB).unwrap();
        assert!(matches!(
            ObjectId::decode_from(&mut d),
            Err(DecodeError::InvalidValue { .. })
        ));
    }
}
