//! Reference Key_IDs and signed-header constants, from Requirements 5.3, 5.4
//! and design.md ("Key IDs", "Crypto", Data Models "signed header").
//!
//! Hashing comes straight from `aws_lc_rs`; length prefixes come from the
//! reference encoder. Nothing here calls the kernel.

use aws_lc_rs::digest;

use super::encoding::{encode_fields, Field};

/// Profile IDs (design.md, `Profile::id`).
pub const PROFILE_DEFAULT: &str = "pqvcs-profile-default-v1";
/// Profile IDs (design.md, `Profile::id`).
pub const PROFILE_STRICT: &str = "pqvcs-profile-strict-v1";

/// Signature algorithm IDs (design.md, `SigAlgorithm`).
pub const ALG_RFC: &str = "id-MLDSA87-ECDSA-P384-SHA512";
/// Signature algorithm IDs (design.md, `SigAlgorithm`).
pub const ALG_INTERIM: &str = "pqvcs-interim-MLDSA87-ECDSA-P384-SHA512";
/// Signature algorithm IDs (design.md, `SigAlgorithm`).
pub const ALG_STRICT: &str = "ML-DSA-87";

/// Component algorithm names used in component Key_IDs.
pub const COMPONENT_MLDSA: &str = "ML-DSA-87";
/// Component algorithm names used in component Key_IDs.
pub(crate) const COMPONENT_ECDSA: &str = "ECDSA-P384";

/// ML-DSA-87 public key and signature sizes (FIPS 204, Table 2).
pub const MLDSA87_PK_LEN: usize = 2592;
/// ML-DSA-87 signature size (FIPS 204, Table 2).
pub const MLDSA87_SIG_LEN: usize = 4627;

fn sha384_of_fields(fields: &[Field]) -> Vec<u8> {
    let mut input = Vec::new();
    encode_fields(&mut input, fields);
    digest::digest(&digest::SHA384, &input).as_ref().to_vec()
}

/// `SHA-384(enc(component_alg) || enc(public_key))`.
pub fn component_key_id(component_alg: &str, public_key: &[u8]) -> Vec<u8> {
    sha384_of_fields(&[
        Field::Bytes(component_alg.as_bytes().to_vec()),
        Field::Bytes(public_key.to_vec()),
    ])
}

/// `SHA-384(enc(bound_alg_id) || enc(mldsa_pk) || enc(ecdsa_pk))`.
pub fn composite_key_id(bound_alg_id: &str, mldsa_pk: &[u8], ecdsa_pk: &[u8]) -> Vec<u8> {
    sha384_of_fields(&[
        Field::Bytes(bound_alg_id.as_bytes().to_vec()),
        Field::Bytes(mldsa_pk.to_vec()),
        Field::Bytes(ecdsa_pk.to_vec()),
    ])
}

/// The signed header fields H2 to H4 for a key with the given encoded public
/// key: composite keys are the ML-DSA key followed by the ECDSA point.
pub fn header_fields(profile_id: &str, alg_id: &str, encoded_pk: &[u8]) -> Vec<Field> {
    let key_ids = if alg_id == ALG_STRICT {
        vec![component_key_id(COMPONENT_MLDSA, encoded_pk)]
    } else {
        let (mldsa, ecdsa) = encoded_pk.split_at(MLDSA87_PK_LEN);
        vec![
            component_key_id(COMPONENT_MLDSA, mldsa),
            component_key_id(COMPONENT_ECDSA, ecdsa),
        ]
    };
    vec![
        Field::Bytes(profile_id.as_bytes().to_vec()),
        Field::Bytes(alg_id.as_bytes().to_vec()),
        Field::List(
            key_ids
                .into_iter()
                .map(|id| vec![Field::Bytes(id)])
                .collect(),
        ),
    ]
}
