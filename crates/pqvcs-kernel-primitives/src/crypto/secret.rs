//! Exportable keys and the Secret_Key format (signing on-ramp, Requirement 2).
//!
//! A Secret_Key is the canonical record `pqvcs/secretkey/v1` holding, in order,
//! the algorithm ID the key is bound to, the private key and the Key_ID. The
//! private key follows RFC 10073 section 4.2: the 32-byte ML-DSA-87 seed, then
//! for composite keys the fixed 64-byte RFC 5915 `ECPrivateKey`
//! `30 3e 02 01 01 04 30 ‖ scalar(48) ‖ a0 07 06 05 2b 81 04 00 22`. Its text
//! form, Secret_Key_Text, is [`SECRET_KEY_TEXT_PREFIX`] and the lowercase hex
//! of the encoding.
//!
//! Only [`KeyPair::generate_exportable`] makes keys that can be exported;
//! [`KeyPair::generate`] and [`KeyPair::generate_composite`] keep theirs inside
//! AWS-LC (Requirement 2.10). The ECDSA scalar comes from AWS-LC's
//! `as_be_bytes`, never from our own code (`docs/spike-onramp-keys.md`).
//!
//! **Private-key memory (Requirement 2.11).** Every buffer here that holds
//! private bytes is a [`Zeroizing`] value created at its final size: the seed,
//! the private key, the encoding (through [`Encoder::with_capacity`], and
//! returned by [`SecretKey::encode`] still as a `Zeroizing` value), the text,
//! and the decoded bytes in [`SecretKey::from_text`]. For that reason
//! `SecretKey` has its own `encode` and `decode` instead of implementing
//! [`Canonical`](crate::encoding::Canonical), whose `encode` returns a plain
//! `Vec<u8>`.
//!
// shortcut: AWS-LC's internal key copies, the OS environment block, pipe
// buffers, swap, core dumps and terminal scrollback after --print-secret are
// not cleared by us; upgrade with the M2 OS keystore.

use std::fmt;

use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_ASN1_SIGNING};
use zeroize::Zeroizing;

use super::backend::default_backend;
use super::keys::{
    default_composite_algorithm, EcdsaPrivate, KeyId, KeyPair, MlDsaPrivate, Profile, SigAlgorithm,
    MLDSA_SEED_LEN,
};
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, PrimitiveError};

/// The fixed start of every Secret_Key_Text (Requirement 2.4).
pub const SECRET_KEY_TEXT_PREFIX: &str = "pqvcs-secret-key-v1:";

/// The bytes before the scalar in the 64-byte RFC 5915 form: SEQUENCE (62
/// bytes), INTEGER 1, OCTET STRING (48 bytes).
#[doc(hidden)]
pub const ECDSA_FORM_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
/// The bytes after the scalar: `[0]` with the `secp384r1` OID, no public key.
#[doc(hidden)]
pub const ECDSA_FORM_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
/// ECDSA P-384 scalar length.
const ECDSA_SCALAR_LEN: usize = 48;
/// The whole 64-byte RFC 5915 form.
const ECDSA_FORM_LEN: usize = 64;
/// The P-384 group order n (SEC 2, section 2.5.1), big-endian.
#[doc(hidden)]
pub const P384_ORDER: [u8; ECDSA_SCALAR_LEN] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, //
    0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// Longest Secret_Key encoding (an interim-bound composite key), so text
/// longer than twice this is refused before anything is allocated.
#[doc(hidden)]
pub const MAX_ENCODED_LEN: usize = 214;

/// The private key length for `alg`: 96 bytes composite, 32 bytes strict.
fn private_len(alg: SigAlgorithm) -> usize {
    if alg.is_composite() {
        MLDSA_SEED_LEN.saturating_add(ECDSA_FORM_LEN)
    } else {
        MLDSA_SEED_LEN
    }
}

/// The exact Secret_Key encoding length for `alg`: 203 bytes for an RFC-bound
/// composite key, 214 interim-bound, 120 strict.
#[doc(hidden)]
pub fn encoded_len(alg: SigAlgorithm) -> usize {
    let tag = DomainTag::SECRET_KEY.name().len().saturating_add(1);
    let field = |n: usize| n.saturating_add(4);
    tag.saturating_add(field(alg.id().len()))
        .saturating_add(field(private_len(alg)))
        .saturating_add(field(KeyId::LEN))
}

#[doc(hidden)]
pub const ERR_ECDSA_FORM: &str = "ECDSA private key is not the 64-byte RFC 5915 form";
#[doc(hidden)]
pub const ERR_ECDSA_SCALAR: &str = "ECDSA private key is 0 or not below the P-384 group order";

/// Checks that `form` is exactly the 64-byte RFC 5915 form with a scalar `s`,
/// `0 < s < n` (Requirement 2.12). This runs before AWS-LC sees the bytes,
/// because `EcdsaKeyPair::from_private_key_der` also accepts PKCS#8, trailing
/// bytes and shorter scalars, which would give one key several encodings.
#[doc(hidden)]
pub fn check_ecdsa_form(form: &[u8]) -> Result<(), &'static str> {
    let scalar = form
        .strip_prefix(ECDSA_FORM_PREFIX.as_slice())
        .and_then(|rest| rest.strip_suffix(ECDSA_FORM_SUFFIX.as_slice()))
        .filter(|scalar| scalar.len() == ECDSA_SCALAR_LEN)
        .ok_or(ERR_ECDSA_FORM)?;
    // Equal-length big-endian byte strings compare like the numbers they hold.
    if scalar.iter().all(|&b| b == 0) || scalar >= P384_ORDER.as_slice() {
        return Err(ERR_ECDSA_SCALAR);
    }
    Ok(())
}

/// Private key bytes, cleared when dropped. `Debug` prints nothing of them.
#[doc(hidden)]
pub struct SecretBytes(#[doc(hidden)] pub Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// A copy of `b` in a buffer of exactly its length.
    #[doc(hidden)]
    pub fn copy_of(b: &[u8]) -> Self {
        let mut v = Zeroizing::new(Vec::with_capacity(b.len()));
        v.extend_from_slice(b);
        Self(v)
    }

    #[doc(hidden)]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// A Secret_Key_Text, cleared when dropped. `Debug` prints nothing of it, and
/// it has no `Display`.
pub struct SecretText(#[doc(hidden)] pub Zeroizing<String>);

impl SecretText {
    /// The text: [`SECRET_KEY_TEXT_PREFIX`] and lowercase hex, no line ending.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText(<redacted>)")
    }
}

/// An exported private key bound to one algorithm (Requirement 2).
///
/// Made only by [`KeyPair::generate_exportable`] or by decoding. `Debug`
/// prints only the Key_ID (Requirement 2.9).
pub struct SecretKey {
    #[doc(hidden)]
    pub alg: SigAlgorithm,
    #[doc(hidden)]
    pub private: SecretBytes,
    #[doc(hidden)]
    pub key_id: KeyId,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.alg == other.alg
            && self.key_id == other.key_id
            && self.private.as_slice() == other.private.as_slice()
    }
}

impl Eq for SecretKey {}

impl SecretKey {
    /// The algorithm the key is bound to.
    pub fn alg(&self) -> SigAlgorithm {
        self.alg
    }

    /// The Key_ID the record carries.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// Rebuilds the key pair with exactly the algorithm binding this key names,
    /// never another one (Requirements 2.5, 2.7).
    ///
    /// - [`PrimitiveError::ContextUnavailable`] for an RFC-bound key in a build
    ///   without the ML-DSA context-string capability.
    /// - [`PrimitiveError::SecretKey`] if the ECDSA part is not the exact 64-byte
    ///   form with `0 < scalar < n`, AWS-LC rejects a part, or the rebuilt
    ///   key's Key_ID differs from the stored one.
    pub fn key_pair(&self) -> Result<KeyPair, PrimitiveError> {
        check_context_support(self.alg)?;
        let bad_length = PrimitiveError::SecretKey("private key has the wrong length");
        if self.private.as_slice().len() != private_len(self.alg) {
            return Err(bad_length);
        }
        let (seed, ecdsa_form) = self
            .private
            .as_slice()
            .split_at_checked(MLDSA_SEED_LEN)
            .ok_or(bad_length)?;
        let seed: &[u8; MLDSA_SEED_LEN] = seed
            .try_into()
            .map_err(|_| PrimitiveError::SecretKey("private key has the wrong length"))?;
        let mldsa = MlDsaPrivate::from_seed(seed)
            .map_err(|_| PrimitiveError::SecretKey("ML-DSA-87 seed rejected"))?;
        let ecdsa = if self.alg.is_composite() {
            check_ecdsa_form(ecdsa_form).map_err(PrimitiveError::SecretKey)?;
            Some(
                EcdsaPrivate::from_private_key_der(ecdsa_form)
                    .map_err(|_| PrimitiveError::SecretKey("ECDSA P-384 private key rejected"))?,
            )
        } else {
            None
        };
        let pair = KeyPair::from_parts(self.alg, mldsa, ecdsa)
            .map_err(|_| PrimitiveError::SecretKey("private key does not match its algorithm"))?;
        if pair.key_id() != self.key_id {
            return Err(PrimitiveError::SecretKey(
                "Key_ID does not match the private key",
            ));
        }
        Ok(pair)
    }

    /// The Secret_Key_Text: [`SECRET_KEY_TEXT_PREFIX`] and the lowercase hex
    /// of the encoding, built in one buffer of exact size (Requirement 2.4).
    pub fn to_text(&self) -> Result<SecretText, PrimitiveError> {
        let encoded = self.encode()?;
        let prefix = SECRET_KEY_TEXT_PREFIX.as_bytes();
        let len = encoded
            .len()
            .checked_mul(2)
            .and_then(|n| n.checked_add(prefix.len()))
            .ok_or(PrimitiveError::SecretKey("secret key too long"))?;
        let mut buf = Zeroizing::new(vec![0u8; len]);
        let (head, tail) = buf
            .split_at_mut_checked(prefix.len())
            .ok_or(PrimitiveError::SecretKey("secret key too long"))?;
        head.copy_from_slice(prefix);
        hex::encode_to_slice(encoded.as_slice(), tail)
            .map_err(|_| PrimitiveError::SecretKey("secret key encoding failed"))?;
        match String::from_utf8(std::mem::take(&mut *buf)) {
            Ok(text) => Ok(SecretText(Zeroizing::new(text))),
            Err(e) => {
                // Unreachable (hex is ASCII); clear the bytes anyway.
                drop(Zeroizing::new(e.into_bytes()));
                Err(PrimitiveError::SecretKey("secret key encoding failed"))
            }
        }
    }

    fn decode_text(text: &str) -> Result<Self, PrimitiveError> {
        let rest = text
            .strip_prefix(SECRET_KEY_TEXT_PREFIX)
            .ok_or(PrimitiveError::SecretKey("not a secret key text"))?;
        let digits = rest
            .strip_suffix("\r\n")
            .or_else(|| rest.strip_suffix('\n'))
            .unwrap_or(rest);
        let max_digits = MAX_ENCODED_LEN.saturating_mul(2);
        if digits.is_empty() || digits.len() > max_digits || !digits.len().is_multiple_of(2) {
            return Err(PrimitiveError::SecretKey(
                "secret key text has the wrong length",
            ));
        }
        if !digits
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(PrimitiveError::SecretKey(
                "secret key text is not lowercase hexadecimal",
            ));
        }
        let n = digits.len().checked_div(2).unwrap_or(0);
        let mut bytes = Zeroizing::new(vec![0u8; n]);
        hex::decode_to_slice(digits, bytes.as_mut_slice()).map_err(|_| {
            PrimitiveError::SecretKey("secret key text is not lowercase hexadecimal")
        })?;
        Self::decode(bytes.as_slice()).map_err(secret_decode_error)
    }

    /// Loads a Secret_Key_Text and returns both the decoded [`SecretKey`] and
    /// its validated [`KeyPair`] (Requirements 2.5 to 2.7, 2.12).
    ///
    /// Accepts exactly [`SECRET_KEY_TEXT_PREFIX`], lowercase hex digits, and at
    /// most one trailing `\n` or `\r\n`. Then decodes the record and rebuilds
    /// the key pair with [`key_pair`](Self::key_pair), which checks the
    /// Key_ID. Every failure is [`PrimitiveError::SecretKey`] with a fixed
    /// message, except [`PrimitiveError::ContextUnavailable`] for an RFC-bound
    /// key in an Interim_Build.
    pub fn from_text_with_key_pair(text: &str) -> Result<(Self, KeyPair), PrimitiveError> {
        let key = Self::decode_text(text)?;
        let pair = key.key_pair()?;
        Ok((key, pair))
    }

    /// Decodes only the `(KeyId, SigAlgorithm)` metadata from a
    /// Secret_Key_Text without rebuilding the cryptographic [`KeyPair`].
    ///
    /// Enforces the same text framing, lowercase hex, canonical record
    /// decoding, ECDSA private-key form, and [`PrimitiveError::ContextUnavailable`]
    /// checks as [`from_text_with_key_pair`](Self::from_text_with_key_pair),
    /// while skipping ML-DSA-87 and ECDSA P-384 key expansion. Decoded private
    /// bytes are zeroized on drop. Intended for read-only display and lookup
    /// paths; signing and key-export paths must use
    /// [`from_text_with_key_pair`](Self::from_text_with_key_pair) or
    /// [`from_text`](Self::from_text).
    pub fn metadata_from_text(text: &str) -> Result<(KeyId, SigAlgorithm), PrimitiveError> {
        let key = Self::decode_text(text)?;
        check_context_support(key.alg)?;
        let metadata = (key.key_id(), key.alg());
        drop(key);
        Ok(metadata)
    }

    /// Loads a Secret_Key_Text (Requirements 2.5 to 2.7, 2.12).
    ///
    /// Accepts exactly [`SECRET_KEY_TEXT_PREFIX`], lowercase hex digits, and at
    /// most one trailing `\n` or `\r\n`. Then decodes the record and rebuilds
    /// the key pair with [`key_pair`](Self::key_pair), which checks the
    /// Key_ID. Every failure is [`PrimitiveError::SecretKey`] with a fixed
    /// message, except [`PrimitiveError::ContextUnavailable`] for an RFC-bound
    /// key in an Interim_Build.
    pub fn from_text(text: &str) -> Result<Self, PrimitiveError> {
        let (key, _pair) = Self::from_text_with_key_pair(text)?;
        Ok(key)
    }

    /// The canonical bytes (Requirement 2.2), in a buffer of exact size that
    /// is cleared on drop (Requirement 2.11).
    ///
    /// `SecretKey` does not implement [`Canonical`](crate::encoding::Canonical):
    /// its `encode` returns a plain `Vec<u8>`, which would leave the private
    /// key in memory after the caller drops it. This method and
    /// [`decode`](Self::decode) have the same names and bytes, so only the
    /// return type differs (decisions log, 2026-12-06).
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, PrimitiveError> {
        let mut e = Encoder::with_capacity(Self::TAG, encoded_len(self.alg));
        e.bytes(self.alg.id());
        e.bytes(self.private.as_slice());
        e.bytes(self.key_id.as_bytes());
        // shortcut: on an overflow error Encoder drops its buffer uncleared;
        // impossible here, as every field has a fixed size far below u32::MAX.
        Ok(Zeroizing::new(e.finish()?))
    }
}

/// Refuses an RFC-bound composite key when the active backend lacks ML-DSA
/// context-string support (Requirement 2.7).
fn check_context_support(alg: SigAlgorithm) -> Result<(), PrimitiveError> {
    if alg == SigAlgorithm::CompositeMlDsa87EcdsaP384 && !default_backend().supports_context() {
        return Err(PrimitiveError::ContextUnavailable);
    }
    Ok(())
}

/// A fixed secret-key message for a decoding failure; never the input.
fn secret_decode_error(e: DecodeError) -> PrimitiveError {
    PrimitiveError::SecretKey(match e {
        DecodeError::InvalidValue { field } => field,
        DecodeError::UnknownRecord { .. } => "not a secret key record",
        _ => "malformed secret key record",
    })
}

impl SecretKey {
    /// The record's domain tag, `pqvcs/secretkey/v1`.
    pub const TAG: DomainTag = DomainTag::SECRET_KEY;

    /// Decodes the record and checks each field's form: a known algorithm ID,
    /// a private key of that algorithm's length whose ECDSA part is the exact
    /// 64-byte form with `0 < scalar < n`, and a 48-byte Key_ID. It does not
    /// rebuild the key; [`SecretKey::key_pair`] does. Like
    /// `Canonical::decode`, it rejects any other tag, truncated input and
    /// trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let alg = SigAlgorithm::from_id(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "secret key algorithm",
        })?;
        let private = d.bytes()?;
        if private.len() != private_len(alg) {
            return Err(DecodeError::InvalidValue {
                field: "secret key private key length",
            });
        }
        if alg.is_composite() {
            let form = private.get(MLDSA_SEED_LEN..).unwrap_or_default();
            check_ecdsa_form(form).map_err(|field| DecodeError::InvalidValue { field })?;
        }
        let key_id = KeyId::from_slice(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "secret key Key_ID",
        })?;
        d.finish()?;
        Ok(Self {
            alg,
            private: SecretBytes::copy_of(private),
            key_id,
        })
    }
}

impl KeyPair {
    /// Generates a fresh key pair for `profile` together with its Secret_Key
    /// (Requirement 2.1). Default_Profile keys are bound to
    /// [`default_composite_algorithm`].
    ///
    /// The ML-DSA-87 seed comes from AWS-LC's random generator and is kept;
    /// the ECDSA P-384 key is generated by AWS-LC and its scalar exported with
    /// `as_be_bytes`. The returned pair is the one the Secret_Key loads into.
    pub fn generate_exportable(profile: Profile) -> Result<(KeyPair, SecretKey), PrimitiveError> {
        let alg = match profile {
            Profile::Default => default_composite_algorithm(),
            Profile::Strict => SigAlgorithm::MlDsa87,
        };
        let mut seed = Zeroizing::new([0u8; MLDSA_SEED_LEN]);
        aws_lc_rs::rand::fill(seed.as_mut_slice())
            .map_err(|_| PrimitiveError::InvalidParams("random number generation failed"))?;
        let mldsa = MlDsaPrivate::from_seed(&seed)?;
        let mut private = Zeroizing::new(Vec::with_capacity(private_len(alg)));
        private.extend_from_slice(seed.as_slice());
        let ecdsa = if alg.is_composite() {
            let key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING)
                .map_err(|_| PrimitiveError::InvalidParams("ECDSA P-384 key generation failed"))?;
            // A Buffer that AWS-LC zeroizes on drop, always 48 bytes for P-384.
            let scalar = key
                .private_key()
                .as_be_bytes()
                .map_err(|_| PrimitiveError::InvalidParams("ECDSA P-384 key export failed"))?;
            if scalar.as_ref().len() != ECDSA_SCALAR_LEN {
                return Err(PrimitiveError::InvalidParams(
                    "ECDSA P-384 key export failed",
                ));
            }
            private.extend_from_slice(&ECDSA_FORM_PREFIX);
            private.extend_from_slice(scalar.as_ref());
            private.extend_from_slice(&ECDSA_FORM_SUFFIX);
            Some(EcdsaPrivate::from_key(key)?)
        } else {
            None
        };
        if alg.is_composite() {
            let ecdsa_form =
                private
                    .as_slice()
                    .get(MLDSA_SEED_LEN..)
                    .ok_or(PrimitiveError::SecretKey(
                        "private key has the wrong length",
                    ))?;
            check_ecdsa_form(ecdsa_form).map_err(PrimitiveError::SecretKey)?;
        }
        let generated = KeyPair::from_parts(alg, mldsa, ecdsa)?;
        let secret = SecretKey {
            alg,
            private: SecretBytes(private),
            key_id: generated.key_id(),
        };
        Ok((generated, secret))
    }
}
