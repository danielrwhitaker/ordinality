//! Reference encoders for the signing on-ramp's records, written from the
//! Data Models tables in `.kiro/specs/signing-onramp/design.md` without
//! calling production code.
//!
//! - SecretKey (`pqvcs/secretkey/v1`): algorithm ID (bytes), private key
//!   (bytes), Key_ID (bytes), in that order (on-ramp Requirement 2.2).
//! - Secret_Key_Text: `pqvcs-secret-key-v1:` and the lowercase hex of the
//!   SecretKey encoding (on-ramp Requirement 2.4).
//!
//! - ArtifactStatement (`pqvcs/artifactsig/v1`, signed): the M1 signed header
//!   (profile ID, algorithm ID, component Key_IDs), then the signer public key
//!   as a Typed_Public_Key (algorithm ID, key bytes), the artifact digest as
//!   two byte strings (hash name, raw digest), the length (u64), five claims
//!   (bytes, absent when unknown: name, source repository, source revision,
//!   release tag, CI run) and the signing time (u64) (on-ramp Requirement 6).
//! - SignatureFile (`pqvcs/artifactsigfile/v1`): the statement bytes, the
//!   signature algorithm ID and the signature bytes (on-ramp Requirement 7.1).
//! - Statement_ID: the statement's hash algorithm over the statement bytes
//!   only (on-ramp Requirement 6.7).

use super::encoding::{encode_record, Field};
use super::hash::{digest_by_name, lower_hex};
use super::keys::{header_fields, ALG_STRICT, PROFILE_DEFAULT, PROFILE_STRICT};

/// The SecretKey domain tag.
pub const TAG_SECRET_KEY: &str = "pqvcs/secretkey/v1";

/// The Secret_Key_Text prefix.
pub const SECRET_KEY_TEXT_PREFIX: &str = "pqvcs-secret-key-v1:";

/// Bytes before the scalar in the fixed 64-byte RFC 5915 `ECPrivateKey`.
pub(crate) const RFC5915_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
/// Bytes after the scalar: `[0]` holding the `secp384r1` OID, no public key.
pub(crate) const RFC5915_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// The SecretKey encoding.
pub fn secret_key(alg_id: &str, private_key: &[u8], key_id: &[u8]) -> Vec<u8> {
    encode_record(
        TAG_SECRET_KEY,
        &[
            Field::Bytes(alg_id.as_bytes().to_vec()),
            Field::Bytes(private_key.to_vec()),
            Field::Bytes(key_id.to_vec()),
        ],
    )
}

/// The Secret_Key_Text of an encoding.
pub fn secret_key_text(encoding: &[u8]) -> String {
    format!("{SECRET_KEY_TEXT_PREFIX}{}", lower_hex(encoding))
}

/// A composite private key (RFC 10073 section 4.2): the 32-byte ML-DSA-87
/// seed, then the 64-byte RFC 5915 form of the 48-byte ECDSA P-384 scalar.
pub fn composite_private_key(seed: &[u8], scalar: &[u8]) -> Vec<u8> {
    assert_eq!(seed.len(), 32, "reference: ML-DSA seed is 32 bytes");
    assert_eq!(scalar.len(), 48, "reference: P-384 scalar is 48 bytes");
    [seed, &RFC5915_PREFIX, scalar, &RFC5915_SUFFIX].concat()
}

/// The ArtifactStatement domain tag.
pub const TAG_ARTIFACT_SIG: &str = "pqvcs/artifactsig/v1";
/// The SignatureFile domain tag.
pub const TAG_ARTIFACT_SIG_FILE: &str = "pqvcs/artifactsigfile/v1";

/// The profile ID an algorithm belongs to (M1 design.md, `SigAlgorithm::profile`).
pub fn profile_for(alg_id: &str) -> &'static str {
    if alg_id == ALG_STRICT {
        PROFILE_STRICT
    } else {
        PROFILE_DEFAULT
    }
}

/// The five byte-string claims in field order (4 to 8), `None` when absent.
pub type SpecClaims = [Option<Vec<u8>>; 5];

/// The ArtifactStatement encoding for a signer with algorithm `alg_id` and
/// encoded public key `pk`.
pub fn artifact_statement(
    alg_id: &str,
    pk: &[u8],
    hash_name: &str,
    digest: &[u8],
    length: u64,
    claims: &SpecClaims,
    signing_time: u64,
) -> Vec<u8> {
    let mut fields = header_fields(profile_for(alg_id), alg_id, pk);
    fields.push(Field::Bytes(alg_id.as_bytes().to_vec()));
    fields.push(Field::Bytes(pk.to_vec()));
    fields.push(Field::Bytes(hash_name.as_bytes().to_vec()));
    fields.push(Field::Bytes(digest.to_vec()));
    fields.push(Field::U64(length));
    for claim in claims {
        fields.push(match claim {
            Some(v) => {
                assert!(!v.is_empty(), "reference: a present claim is non-empty");
                Field::Bytes(v.clone())
            }
            None => Field::Absent,
        });
    }
    fields.push(Field::U64(signing_time));
    encode_record(TAG_ARTIFACT_SIG, &fields)
}

/// The SignatureFile encoding.
pub fn signature_file(statement: &[u8], alg_id: &str, signature: &[u8]) -> Vec<u8> {
    encode_record(
        TAG_ARTIFACT_SIG_FILE,
        &[
            Field::Bytes(statement.to_vec()),
            Field::Bytes(alg_id.as_bytes().to_vec()),
            Field::Bytes(signature.to_vec()),
        ],
    )
}

/// The raw Statement_ID digest.
pub fn statement_id(hash_name: &str, statement: &[u8]) -> Vec<u8> {
    digest_by_name(hash_name, statement)
}

/// The rendered Artifact_Digest of `data`: `<hash name>:<lowercase hex>`.
pub fn digest_text(hash_name: &str, data: &[u8]) -> String {
    format!(
        "{hash_name}:{}",
        lower_hex(&digest_by_name(hash_name, data))
    )
}

/// Splits a record into its byte-string fields: the tag and its zero byte,
/// then 4-byte big-endian lengths and contents, with nothing left over.
/// `None` if the bytes don't have that shape.
pub fn split_byte_fields(record: &[u8], tag: &str) -> Option<Vec<Vec<u8>>> {
    let mut rest = record
        .strip_prefix(tag.as_bytes())?
        .strip_prefix(&[0u8][..])?;
    let mut fields = Vec::new();
    while !rest.is_empty() {
        if rest.len() < 4 {
            return None;
        }
        let n = (usize::from(rest[0]) << 24)
            | (usize::from(rest[1]) << 16)
            | (usize::from(rest[2]) << 8)
            | usize::from(rest[3]);
        if rest.len() < 4 + n {
            return None;
        }
        fields.push(rest[4..4 + n].to_vec());
        rest = &rest[4 + n..];
    }
    Some(fields)
}
