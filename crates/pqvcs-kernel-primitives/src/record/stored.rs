//! Stored records and signer public key files (M2 Requirements 4.1, 4.8).
//!
//! - **StoredRecord** (`pqvcs/storedrecord/v1`, container): signed payload
//!   (bytes), signature algorithm ID (bytes), signature (bytes). The
//!   algorithm ID must equal the payload header's H3; [`StoredRecord::to_signed`]
//!   checks that. It is how M2 stores a signed record on disk: each
//!   Operation_Log frame and each `.ord/runs/<id>/delegation` file is one.
//! - **PublicKeyFile** (`pqvcs/publickey/v1`, container): one
//!   Typed_Public_Key (algorithm ID bytes, key bytes), the content of
//!   `.ord/signers/<Key_ID hex>`.
//!
//! Neither is hashed or signed. An Op_ID is the hash of the payload alone
//! (E1), so a Stored_Record's signature bytes never reach any ID.

use std::fmt;

use crate::crypto::{PublicKey, SigAlgorithm, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, PrimitiveError};
use crate::record::{Payload, Signable, SignedHeader, SignedRecord};

/// A signed payload and its signature, as stored.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredRecord {
    /// The canonical payload bytes that were signed.
    pub payload: Vec<u8>,
    /// The signature over [`payload`](Self::payload), with its algorithm.
    pub signature: Signature,
}

impl fmt::Debug for StoredRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredRecord")
            .field("payload_len", &self.payload.len())
            .field("signature_alg", &self.signature.alg())
            .field("signature_len", &self.signature.bytes().len())
            .finish()
    }
}

impl Canonical for StoredRecord {
    const TAG: DomainTag = DomainTag::STORED_RECORD;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(Self::TAG);
        e.bytes(&self.payload);
        e.bytes(self.signature.alg().id());
        e.bytes(self.signature.bytes());
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] if the signature algorithm ID is not one
    /// the kernel defines. The payload is not looked at; see
    /// [`to_signed`](Self::to_signed).
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let payload = d.bytes()?.to_vec();
        let alg = d.bytes()?;
        let signature = d.bytes()?.to_vec();
        d.finish()?;
        let alg = SigAlgorithm::from_id(alg).ok_or(DecodeError::InvalidValue {
            field: "signature algorithm id",
        })?;
        Ok(Self {
            payload,
            signature: Signature::new(alg, signature),
        })
    }
}

impl StoredRecord {
    /// The stored form of `record`.
    pub fn from_signed<T>(record: &SignedRecord<T>) -> Self {
        Self {
            payload: record.payload.clone(),
            signature: record.signature.clone(),
        }
    }

    /// The signed record of type `T` this holds.
    ///
    /// Checks that the payload starts with `T`'s tag
    /// ([`DecodeError::UnknownRecord`] otherwise) and a well-formed signed
    /// header whose algorithm ID is the signature's
    /// ([`DecodeError::InvalidValue`] otherwise). The rest of the payload is
    /// decoded by [`SignedRecord::decode_record`], and the signature checked
    /// by [`SignedRecord::verify`].
    pub fn to_signed<T: Signable>(&self) -> Result<SignedRecord<T>, DecodeError> {
        let mut d = Decoder::new(&self.payload, T::TAG)?;
        let header = SignedHeader::decode_from(&mut d)?;
        if header.alg != self.signature.alg() {
            return Err(DecodeError::InvalidValue {
                field: "signature algorithm id",
            });
        }
        Ok(SignedRecord::from_parts(
            self.payload.clone(),
            self.signature.clone(),
        ))
    }

    /// Decodes this stored payload as record type `T` and checks the signed
    /// header's algorithm binding, without cloning the payload or signature.
    ///
    /// This is the validation [`to_signed`](Self::to_signed) and
    /// [`SignedRecord::decode_payload`] apply together, in the same order:
    /// record type, signed header, header/signature algorithm match, then the
    /// record fields and their header checks.
    pub fn decode_signed_payload<T: Signable>(&self) -> Result<Payload<T>, DecodeError> {
        decode_signed_payload_bytes(&self.payload, self.signature.alg())
    }

    /// Validates a canonical `StoredRecord` frame body and decodes its signed
    /// payload of type `T` directly from `bytes` without allocating `Vec<u8>`
    /// copies of the payload or signature.
    ///
    /// Returns the borrowed canonical payload slice together with the decoded
    /// [`Payload<T>`]. Applies the exact same container and header validation
    /// order as [`StoredRecord::decode`] followed by
    /// [`StoredRecord::decode_signed_payload`].
    pub fn decode_borrowed_signed_payload<T: Signable>(
        bytes: &[u8],
    ) -> Result<(&[u8], Payload<T>), DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let payload = d.bytes()?;
        let alg = d.bytes()?;
        let _signature = d.bytes()?;
        d.finish()?;
        let alg = SigAlgorithm::from_id(alg).ok_or(DecodeError::InvalidValue {
            field: "signature algorithm id",
        })?;
        let decoded = decode_signed_payload_bytes(payload, alg)?;
        Ok((payload, decoded))
    }
}

fn decode_signed_payload_bytes<T: Signable>(
    payload: &[u8],
    sig_alg: SigAlgorithm,
) -> Result<Payload<T>, DecodeError> {
    let mut d = Decoder::new(payload, T::TAG)?;
    let header = SignedHeader::decode_from(&mut d)?;
    if header.alg != sig_alg {
        return Err(DecodeError::InvalidValue {
            field: "signature algorithm id",
        });
    }
    let record = T::decode_fields(&mut d)?;
    d.finish()?;
    record.check_header(&header)?;
    Ok(Payload { header, record })
}

/// A signer's public key file: one Typed_Public_Key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyFile {
    /// The key, with the algorithm it is bound to.
    pub key: PublicKey,
}

impl Canonical for PublicKeyFile {
    const TAG: DomainTag = DomainTag::PUBLIC_KEY;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(Self::TAG);
        self.key.encode_typed_into(&mut e);
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] if the algorithm ID is unknown or the key
    /// doesn't fit it.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let key = PublicKey::decode_typed_from(&mut d)?;
        d.finish()?;
        Ok(Self { key })
    }
}
