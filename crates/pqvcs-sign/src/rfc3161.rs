//! RFC 3161 timestamp token (`TimeStampResp` / CMS `SignedData` / `TSTInfo`)
//! ASN.1 DER parser and cryptographic verifier.
//!
//! Pure Rust with `#![forbid(unsafe_code)]`; all cryptographic hashing and
//! RSA/ECDSA signature verification goes through `pqvcs-kernel::crypto::jws`
//! (`aws-lc-rs`).

use pqvcs_kernel_primitives::crypto::jws::{
    sha256_digest, sha384_digest, sha512_digest, verify_ecdsa_p256_sha256_asn1,
    verify_ecdsa_p384_sha384_asn1, verify_jws_rs256, verify_rsa_pkcs1_sha384,
    verify_rsa_pkcs1_sha512,
};

use crate::https::parse_pem_certificates;

// Well-known OID encodings (content bytes without tag 0x06 and length).
/// `1.2.840.113549.1.7.2` (`id-signedData`)
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
/// `1.2.840.113549.1.9.16.1.4` (`id-ct-TSTInfo`)
const OID_TST_INFO: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];
/// `1.2.840.113549.1.9.4` (`id-messageDigest`)
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];

/// `2.16.840.1.101.3.4.2.1` (`id-sha256`)
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
/// `2.16.840.1.101.3.4.2.2` (`id-sha384`)
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
/// `2.16.840.1.101.3.4.2.3` (`id-sha512`)
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

/// `1.2.840.113549.1.1.1` (`rsaEncryption`)
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// `1.2.840.113549.1.1.11` (`sha256WithRSAEncryption`)
const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
/// `1.2.840.113549.1.1.12` (`sha384WithRSAEncryption`)
const OID_SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
/// `1.2.840.113549.1.1.13` (`sha512WithRSAEncryption`)
const OID_SHA512_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
/// `1.2.840.10045.2.1` (`id-ecPublicKey`)
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `1.2.840.10045.3.1.7` (`secp256r1` / P-256)
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `1.3.132.0.34` (`secp384r1` / P-384)
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
/// `1.2.840.10045.4.3.2` (`ecdsa-with-SHA256`)
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// `1.2.840.10045.4.3.3` (`ecdsa-with-SHA384`)
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

/// Digest algorithm used in RFC 3161 `messageImprint` or CMS `SignerInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsaHashAlg {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl TsaHashAlg {
    fn from_oid(oid: &[u8]) -> Option<Self> {
        if oid == OID_SHA256 {
            Some(Self::Sha256)
        } else if oid == OID_SHA384 {
            Some(Self::Sha384)
        } else if oid == OID_SHA512 {
            Some(Self::Sha512)
        } else {
            None
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha256_digest(data).to_vec(),
            Self::Sha384 => sha384_digest(data).to_vec(),
            Self::Sha512 => sha512_digest(data).to_vec(),
        }
    }
}

/// Parsed and structurally validated RFC 3161 timestamp token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRfc3161Token {
    /// Witnessed timestamp (`TSTInfo.genTime`), in seconds since Unix epoch.
    pub gen_time_secs: u64,
    /// Hash algorithm declared in `TSTInfo.messageImprint`.
    pub imprint_alg: TsaHashAlg,
    /// Expected message imprint digest bytes.
    pub message_imprint: Vec<u8>,
    /// Raw DER bytes of `TSTInfo`.
    tst_info_der: Vec<u8>,
    /// SignerInfo digest algorithm.
    signer_digest_alg: TsaHashAlg,
    /// SignerInfo signature algorithm OID.
    signer_sig_oid: Vec<u8>,
    /// Optional DER-encoded `signedAttrs` (already re-tagged as SET 0x31).
    signed_attrs_set_der: Option<Vec<u8>>,
    /// Raw signature bytes from `SignerInfo.signature`.
    signature: Vec<u8>,
}

/// Verified RFC 3161 timestamp result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRfc3161Timestamp {
    /// Witnessed timestamp (`TSTInfo.genTime`), in seconds since Unix epoch.
    pub gen_time_secs: u64,
    /// Hash algorithm of the verified message imprint.
    pub imprint_alg: TsaHashAlg,
}

/// One ASN.1 DER Tag-Length-Value element.
#[derive(Debug, Clone, Copy)]
struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
}

fn read_tlv(input: &[u8]) -> Result<(DerTlv<'_>, &[u8]), String> {
    let Some(&tag) = input.first() else {
        return Err("unexpected EOF in ASN.1 DER".to_owned());
    };
    let Some(&len_byte) = input.get(1) else {
        return Err("truncated ASN.1 DER length".to_owned());
    };
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 {
            return Err("invalid or indefinite ASN.1 DER length".to_owned());
        }
        let len_slice = input
            .get(2..2usize.saturating_add(num_octets))
            .ok_or_else(|| "truncated ASN.1 DER multi-byte length".to_owned())?;
        if len_slice.first() == Some(&0) {
            return Err("non-minimal ASN.1 DER length".to_owned());
        }
        let mut len = 0usize;
        for &b in len_slice {
            len = (len << 8) | usize::from(b);
        }
        if len < 128 {
            return Err("non-minimal ASN.1 DER length".to_owned());
        }
        (len, 2usize.saturating_add(num_octets))
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| "ASN.1 DER length overflow".to_owned())?;
    let value = input
        .get(hdr_len..end)
        .ok_or_else(|| "ASN.1 DER element truncated".to_owned())?;
    let rest = input.get(end..).unwrap_or_default();
    Ok((DerTlv { tag, value }, rest))
}

fn expect_exact_tlv(input: &[u8], expected_tag: u8) -> Result<&[u8], String> {
    let (tlv, rest) = read_tlv(input)?;
    if tlv.tag != expected_tag {
        return Err(format!(
            "unexpected ASN.1 tag 0x{:02x} (expected 0x{:02x})",
            tlv.tag, expected_tag
        ));
    }
    if !rest.is_empty() {
        return Err("trailing bytes after ASN.1 DER element".to_owned());
    }
    Ok(tlv.value)
}

fn read_expected_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), String> {
    let (tlv, rest) = read_tlv(input)?;
    if tlv.tag != expected_tag {
        return Err(format!(
            "unexpected ASN.1 tag 0x{:02x} (expected 0x{:02x})",
            tlv.tag, expected_tag
        ));
    }
    Ok((tlv.value, rest))
}

fn encode_der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(len.saturating_add(6));
    out.push(tag);
    if len < 128 {
        if let Ok(b) = u8::try_from(len) {
            out.push(b);
        }
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(value);
    out
}

/// Parses an RFC 3161 `TimeStampResp` or bare `TimeStampToken` (`ContentInfo`)
/// and strictly validates its CMS `SignedData` and `TSTInfo` structure.
pub fn parse_rfc3161_der(der: &[u8]) -> Result<ParsedRfc3161Token, String> {
    let outer = expect_exact_tlv(der, 0x30)
        .map_err(|_| "RFC 3161 timestamp token is not a valid DER SEQUENCE".to_owned())?;
    let (first, after_first) = read_tlv(outer)?;

    // Either a TimeStampResp (SEQUENCE { status PKIStatusInfo (0x30), timeStampToken ContentInfo (0x30) })
    // or a bare ContentInfo (SEQUENCE { contentType OID (0x06), content [0] EXPLICIT (0xa0) }).
    let content_info_body = if first.tag == 0x30 {
        // PKIStatusInfo: SEQUENCE { status INTEGER, ... }
        let (status_bytes, _) = read_expected_tlv(first.value, 0x02)?;
        if status_bytes != [0] && status_bytes != [1] {
            return Err("RFC 3161 TimeStampResp status is not granted".to_owned());
        }
        let (token_val, tail) = read_expected_tlv(after_first, 0x30)?;
        if !tail.is_empty() {
            return Err("trailing bytes in RFC 3161 TimeStampResp".to_owned());
        }
        token_val
    } else if first.tag == 0x06 {
        outer
    } else {
        return Err("RFC 3161 token has unexpected outer ASN.1 structure".to_owned());
    };

    // ContentInfo: SEQUENCE { contentType OID(id-signedData), content [0] EXPLICIT SignedData }
    let (ct_oid, rest) = read_expected_tlv(content_info_body, 0x06)?;
    if ct_oid != OID_SIGNED_DATA {
        return Err("RFC 3161 ContentInfo is not CMS SignedData".to_owned());
    }
    let (signed_data_wrapped, tail) = read_expected_tlv(rest, 0xa0)?;
    if !tail.is_empty() {
        return Err("trailing bytes in CMS ContentInfo".to_owned());
    }
    let signed_data = expect_exact_tlv(signed_data_wrapped, 0x30)?;

    // SignedData: version INTEGER, digestAlgorithms SET, encapContentInfo SEQUENCE,
    //             [0] certificates OPTIONAL, [1] crls OPTIONAL, signerInfos SET
    let (_version, rest) = read_expected_tlv(signed_data, 0x02)?;
    let (_digest_algs, rest) = read_expected_tlv(rest, 0x31)?;
    let (encap_ci, mut rest) = read_expected_tlv(rest, 0x30)?;

    // Parse EncapsulatedContentInfo { eContentType OID(id-ct-TSTInfo), eContent [0] EXPLICIT OCTET STRING }
    let (eci_oid, eci_rest) = read_expected_tlv(encap_ci, 0x06)?;
    if eci_oid != OID_TST_INFO {
        return Err("CMS SignedData does not encapsulate id-ct-TSTInfo".to_owned());
    }
    let (eci_ctx, eci_tail) = read_expected_tlv(eci_rest, 0xa0)?;
    if !eci_tail.is_empty() {
        return Err("trailing bytes in EncapsulatedContentInfo".to_owned());
    }
    let tst_info_der = expect_exact_tlv(eci_ctx, 0x04)?;
    let (gen_time_secs, imprint_alg, message_imprint) = parse_tst_info(tst_info_der)?;

    // Skip optional [0] certificates and [1] crls
    while let Ok((tlv, next)) = read_tlv(rest) {
        if tlv.tag == 0xa0 || tlv.tag == 0xa1 {
            rest = next;
        } else {
            break;
        }
    }

    let (signer_infos_set, tail) = read_expected_tlv(rest, 0x31)?;
    if !tail.is_empty() {
        return Err("trailing bytes in CMS SignedData".to_owned());
    }
    let (signer_info, _other_signers) = read_expected_tlv(signer_infos_set, 0x30)?;
    let (signer_digest_alg, signer_sig_oid, signed_attrs_set_der, signature) =
        parse_signer_info(signer_info, tst_info_der)?;

    Ok(ParsedRfc3161Token {
        gen_time_secs,
        imprint_alg,
        message_imprint,
        tst_info_der: tst_info_der.to_vec(),
        signer_digest_alg,
        signer_sig_oid,
        signed_attrs_set_der,
        signature,
    })
}

fn parse_tst_info(tst_info_der: &[u8]) -> Result<(u64, TsaHashAlg, Vec<u8>), String> {
    let body = expect_exact_tlv(tst_info_der, 0x30)?;
    // version INTEGER (1)
    let (ver, rest) = read_expected_tlv(body, 0x02)?;
    if ver != [1] {
        return Err("unsupported TSTInfo version (expected v1)".to_owned());
    }
    // policy OID
    let (_policy, rest) = read_expected_tlv(rest, 0x06)?;
    // messageImprint SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }
    let (imprint_seq, rest) = read_expected_tlv(rest, 0x30)?;
    let (alg_seq, imp_rest) = read_expected_tlv(imprint_seq, 0x30)?;
    let (alg_oid, _) = read_expected_tlv(alg_seq, 0x06)?;
    let imprint_alg = TsaHashAlg::from_oid(alg_oid)
        .ok_or_else(|| "unsupported TSTInfo messageImprint hash algorithm".to_owned())?;
    let (hashed_msg, imp_tail) = read_expected_tlv(imp_rest, 0x04)?;
    if !imp_tail.is_empty() || hashed_msg.is_empty() {
        return Err("malformed TSTInfo messageImprint".to_owned());
    }
    // serialNumber INTEGER
    let (_serial, rest) = read_expected_tlv(rest, 0x02)?;
    // genTime GeneralizedTime (0x18)
    let (gen_time_bytes, _) = read_expected_tlv(rest, 0x18)?;
    let gen_time_secs = parse_generalized_time(gen_time_bytes)?;
    Ok((gen_time_secs, imprint_alg, hashed_msg.to_vec()))
}

type ParsedSignerInfo = (TsaHashAlg, Vec<u8>, Option<Vec<u8>>, Vec<u8>);

fn parse_signer_info(signer_info: &[u8], tst_info_der: &[u8]) -> Result<ParsedSignerInfo, String> {
    // version INTEGER
    let (_ver, rest) = read_expected_tlv(signer_info, 0x02)?;
    // sid SignerIdentifier (SEQUENCE or [0])
    let (_sid, rest) = read_tlv(rest)?;
    // digestAlgorithm AlgorithmIdentifier
    let (dig_alg_seq, mut rest) = read_expected_tlv(rest, 0x30)?;
    let (dig_oid, _) = read_expected_tlv(dig_alg_seq, 0x06)?;
    let signer_digest_alg = TsaHashAlg::from_oid(dig_oid)
        .ok_or_else(|| "unsupported CMS SignerInfo digest algorithm".to_owned())?;

    // Optional signedAttrs [0] IMPLICIT Attributes
    let mut signed_attrs_set_der = None;
    if let Ok((tlv, next)) = read_tlv(rest)
        && tlv.tag == 0xa0
    {
        verify_signed_attrs_message_digest(tlv.value, signer_digest_alg, tst_info_der)?;
        signed_attrs_set_der = Some(encode_der_tlv(0x31, tlv.value));
        rest = next;
    }

    // signatureAlgorithm AlgorithmIdentifier
    let (sig_alg_seq, rest) = read_expected_tlv(rest, 0x30)?;
    let (sig_oid, _) = read_expected_tlv(sig_alg_seq, 0x06)?;
    // signature OCTET STRING
    let (signature, _) = read_expected_tlv(rest, 0x04)?;
    if signature.is_empty() {
        return Err("empty CMS signature".to_owned());
    }
    Ok((
        signer_digest_alg,
        sig_oid.to_vec(),
        signed_attrs_set_der,
        signature.to_vec(),
    ))
}

fn verify_signed_attrs_message_digest(
    attrs_body: &[u8],
    digest_alg: TsaHashAlg,
    tst_info_der: &[u8],
) -> Result<(), String> {
    let expected = digest_alg.digest(tst_info_der);
    let mut cur = attrs_body;
    let mut found = false;
    while !cur.is_empty() {
        let (attr_seq, next) = read_expected_tlv(cur, 0x30)?;
        cur = next;
        let (attr_oid, attr_rest) = read_expected_tlv(attr_seq, 0x06)?;
        if attr_oid == OID_MESSAGE_DIGEST {
            let (values_set, _) = read_expected_tlv(attr_rest, 0x31)?;
            let (digest_val, _) = read_expected_tlv(values_set, 0x04)?;
            if digest_val != expected.as_slice() {
                return Err("CMS signedAttrs messageDigest does not match TSTInfo".to_owned());
            }
            found = true;
        }
    }
    if !found {
        return Err("CMS signedAttrs is missing messageDigest attribute".to_owned());
    }
    Ok(())
}

/// Parses an ASN.1 `GeneralizedTime` (`YYYYMMDDHHMMSS[.fff]Z`) into Unix epoch seconds.
fn parse_generalized_time(bytes: &[u8]) -> Result<u64, String> {
    let s =
        std::str::from_utf8(bytes).map_err(|_| "TSTInfo genTime is not valid UTF-8".to_owned())?;
    let Some(core) = s.strip_suffix('Z') else {
        return Err("TSTInfo genTime must be UTC ('Z')".to_owned());
    };
    let main = core.split('.').next().unwrap_or(core);
    if main.len() != 14 || !main.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid TSTInfo genTime '{s}'"));
    }
    let year: i64 = main
        .get(0..4)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "invalid year in genTime".to_owned())?;
    let month: u32 = main
        .get(4..6)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "invalid month in genTime".to_owned())?;
    let day: u32 = main
        .get(6..8)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "invalid day in genTime".to_owned())?;
    let hour: u64 = main
        .get(8..10)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "invalid hour in genTime".to_owned())?;
    let min: u64 = main
        .get(10..12)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "invalid minute in genTime".to_owned())?;
    let sec: u64 = main
        .get(12..14)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "invalid second in genTime".to_owned())?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return Err(format!("out-of-range TSTInfo genTime '{s}'"));
    }
    let days = days_from_civil(year, month, day)?;
    let secs = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(hour.saturating_mul(3600)))
        .and_then(|d| d.checked_add(min.saturating_mul(60)))
        .and_then(|d| d.checked_add(sec))
        .ok_or_else(|| "genTime timestamp overflow".to_owned())?;
    Ok(secs)
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> Result<u64, String> {
    let y = if month <= 2 {
        year.saturating_sub(1)
    } else {
        year
    };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = ((153i64
        .saturating_mul(if m > 2 {
            m.saturating_sub(3)
        } else {
            m.saturating_add(9)
        })
        .saturating_add(2))
        / 5)
    .saturating_add(d.saturating_sub(1));
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe / 4)
        .saturating_sub(yoe / 100)
        .saturating_add(doy);
    let days = era
        .saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468);
    u64::try_from(days).map_err(|_| "genTime precedes Unix epoch".to_owned())
}

/// Public key extracted from a trusted TSA X.509 certificate.
#[derive(Debug, Clone)]
enum TsaPublicKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcP256(Vec<u8>),
    EcP384(Vec<u8>),
}

fn extract_spki_from_x509_cert(cert_der: &[u8]) -> Result<TsaPublicKey, String> {
    let cert_body = expect_exact_tlv(cert_der, 0x30)?;
    let (tbs, _) = read_expected_tlv(cert_body, 0x30)?;
    let mut cur = tbs;
    // Optional [0] EXPLICIT version
    if let Ok((tlv, next)) = read_tlv(cur)
        && tlv.tag == 0xa0
    {
        cur = next;
    }
    // serialNumber INTEGER
    let (_, cur) = read_expected_tlv(cur, 0x02)?;
    // signature AlgorithmIdentifier SEQUENCE
    let (_, cur) = read_expected_tlv(cur, 0x30)?;
    // issuer Name SEQUENCE
    let (_, cur) = read_expected_tlv(cur, 0x30)?;
    // validity Validity SEQUENCE
    let (_, cur) = read_expected_tlv(cur, 0x30)?;
    // subject Name SEQUENCE
    let (_, cur) = read_expected_tlv(cur, 0x30)?;
    // subjectPublicKeyInfo SEQUENCE
    let (spki, _) = read_expected_tlv(cur, 0x30)?;
    parse_spki(spki)
}

fn parse_spki(spki: &[u8]) -> Result<TsaPublicKey, String> {
    let (alg_seq, rest) = read_expected_tlv(spki, 0x30)?;
    let (alg_oid, alg_params) = read_expected_tlv(alg_seq, 0x06)?;
    let (bit_string, _) = read_expected_tlv(rest, 0x03)?;
    if bit_string.first() != Some(&0x00) {
        return Err("X.509 SubjectPublicKeyInfo BIT STRING has non-zero unused bits".to_owned());
    }
    let key_bytes = bit_string.get(1..).unwrap_or_default();
    if alg_oid == OID_RSA_ENCRYPTION {
        let rsa_seq = expect_exact_tlv(key_bytes, 0x30)?;
        let (n_raw, rest) = read_expected_tlv(rsa_seq, 0x02)?;
        let (e_raw, tail) = read_expected_tlv(rest, 0x02)?;
        if !tail.is_empty() {
            return Err("trailing bytes in RSA public key".to_owned());
        }
        let n = n_raw.strip_prefix(&[0x00]).unwrap_or(n_raw).to_vec();
        let e = e_raw.strip_prefix(&[0x00]).unwrap_or(e_raw).to_vec();
        Ok(TsaPublicKey::Rsa { n, e })
    } else if alg_oid == OID_EC_PUBLIC_KEY {
        let (curve_oid, _) = read_expected_tlv(alg_params, 0x06)?;
        if curve_oid == OID_P256 {
            Ok(TsaPublicKey::EcP256(key_bytes.to_vec()))
        } else if curve_oid == OID_P384 {
            Ok(TsaPublicKey::EcP384(key_bytes.to_vec()))
        } else {
            Err("unsupported TSA EC curve (expected P-256 or P-384)".to_owned())
        }
    } else {
        Err("unsupported TSA certificate public key algorithm".to_owned())
    }
}

/// Validates structural ASN.1 DER, CMS `SignedData`, and `TSTInfo` of an RFC
/// 3161 timestamp token.
pub fn validate_rfc3161_der(der: &[u8]) -> Result<ParsedRfc3161Token, String> {
    parse_rfc3161_der(der)
}

/// Verifies an RFC 3161 timestamp token's CMS signature against one or more
/// trusted TSA certificates (PEM or DER) and checks that `TSTInfo.messageImprint`
/// matches the digest of `expected_timestamped_data`.
pub fn verify_rfc3161_timestamp(
    der: &[u8],
    expected_timestamped_data: &[u8],
    tsa_cert_bytes: &[u8],
) -> Result<VerifiedRfc3161Timestamp, String> {
    let parsed = parse_rfc3161_der(der)?;

    // 1. Check messageImprint against expected timestamped data.
    let actual_imprint = parsed.imprint_alg.digest(expected_timestamped_data);
    if actual_imprint != parsed.message_imprint {
        return Err("RFC 3161 messageImprint does not match the attested OIDC token".to_owned());
    }

    // 2. Parse trusted TSA certificate(s) (PEM or DER).
    let cert_ders = if let Ok(text) = std::str::from_utf8(tsa_cert_bytes) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            parse_pem_certificates(text)?
        } else {
            vec![tsa_cert_bytes.to_vec()]
        }
    } else {
        vec![tsa_cert_bytes.to_vec()]
    };
    let mut keys = Vec::new();
    for cert_der in &cert_ders {
        if let Ok(k) = extract_spki_from_x509_cert(cert_der) {
            keys.push(k);
        }
    }
    if keys.is_empty() {
        return Err("no supported RSA or ECDSA public keys found in TSA certificate".to_owned());
    }

    // 3. Verify CMS signature over signedAttrs (re-tagged as SET) or raw TSTInfo.
    let signed_bytes: &[u8] = match &parsed.signed_attrs_set_der {
        Some(attrs) => attrs.as_slice(),
        None => parsed.tst_info_der.as_slice(),
    };
    for key in &keys {
        let ok = match (
            key,
            parsed.signer_sig_oid.as_slice(),
            parsed.signer_digest_alg,
        ) {
            (TsaPublicKey::Rsa { n, e }, oid, TsaHashAlg::Sha256)
                if oid == OID_SHA256_RSA || oid == OID_RSA_ENCRYPTION =>
            {
                verify_jws_rs256(n, e, signed_bytes, &parsed.signature).is_ok()
            }
            (TsaPublicKey::Rsa { n, e }, oid, TsaHashAlg::Sha384)
                if oid == OID_SHA384_RSA || oid == OID_RSA_ENCRYPTION =>
            {
                verify_rsa_pkcs1_sha384(n, e, signed_bytes, &parsed.signature).is_ok()
            }
            (TsaPublicKey::Rsa { n, e }, oid, TsaHashAlg::Sha512)
                if oid == OID_SHA512_RSA || oid == OID_RSA_ENCRYPTION =>
            {
                verify_rsa_pkcs1_sha512(n, e, signed_bytes, &parsed.signature).is_ok()
            }
            (TsaPublicKey::EcP256(pt), oid, TsaHashAlg::Sha256) if oid == OID_ECDSA_SHA256 => {
                verify_ecdsa_p256_sha256_asn1(pt, signed_bytes, &parsed.signature).is_ok()
            }
            (TsaPublicKey::EcP384(pt), oid, TsaHashAlg::Sha384) if oid == OID_ECDSA_SHA384 => {
                verify_ecdsa_p384_sha384_asn1(pt, signed_bytes, &parsed.signature).is_ok()
            }
            _ => false,
        };
        if ok {
            return Ok(VerifiedRfc3161Timestamp {
                gen_time_secs: parsed.gen_time_secs,
                imprint_alg: parsed.imprint_alg,
            });
        }
    }

    Err(
        "RFC 3161 timestamp signature verification failed against trusted TSA certificate"
            .to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
