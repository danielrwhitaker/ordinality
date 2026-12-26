//! Signed payloads: the signed header, [`SignedRecord`] and the binding checks
//! (Requirements 7 and 8.3, 8.4).
//!
//! Every signed record's payload is:
//!
//! | # | Field | Type |
//! | --- | --- | --- |
//! | H1 | domain tag | raw tag bytes (not length-prefixed) |
//! | H2 | profile ID | bytes |
//! | H3 | algorithm ID | bytes |
//! | H4 | component Key_IDs | list<bytes> (ML-DSA first, then ECDSA for composite) |
//!
//! followed by the record type's own fields in their fixed order. The
//! Entry_ID is the hash of the payload alone; signature bytes are never part
//! of it (Requirement 8.3).

use std::fmt;
use std::marker::PhantomData;

pub mod action;
pub mod agent_change_warrant;
pub mod delegation;
pub mod hosted_policy;
pub mod identity;
pub mod localop;
pub mod stored;
pub mod warrant_enforcement;

pub use action::{ActionRecord, ActionScope, ActionType, Base};
pub use agent_change_warrant::{
    compute_use_key, sign_warrant, verify_warrant_device_signature, warrant_object_id,
    AgentChangeWarrant,
};
pub use delegation::{DelegationRecord, DelegationScope};
pub use hosted_policy::{
    HostedPolicyDecision, HostedPolicyRelease, HOSTED_POLICY_DIGEST_LEN,
    HOSTED_POLICY_REPOSITORY_LEN, MAX_HOSTED_POLICY_BYTES, MAX_HOSTED_POLICY_DECISION_FRAMES,
    MAX_HOSTED_POLICY_DECISION_FRAME_BYTES, MAX_HOSTED_POLICY_TARGET_BYTES,
};
pub use identity::{ApprovalRecord, ApproverRole, IdentityChange, IdentityRecord};
pub use localop::{op_id, op_type, previous_operation_hash, LocalOperationRecord};
pub use stored::{PublicKeyFile, StoredRecord};
pub use warrant_enforcement::{
    enforce_warrant, enforce_warrant_with_verified_delegation, AcceptedWarrantUse,
    VerifiedWarrantContext, WarrantContext, WarrantEnforcementError, WarrantEnforcementResult,
    WarrantUseState,
};

use crate::crypto::{
    verify_signature, KeyId, KeyPair, Profile, PublicKey, SigAlgorithm, Signature,
};
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, PrimitiveError, SigError};
use crate::hash::HashAlgorithm;

/// A record type that is signed: a domain tag and fields that follow the signed header.
pub trait Signable: Sized {
    /// The record type's domain tag.
    const TAG: DomainTag;

    /// Writes the record's fields, in their fixed order, after the header.
    fn encode_fields(&self, e: &mut Encoder);

    /// Reads the fields written by [`encode_fields`](Self::encode_fields).
    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError>;

    /// Checks the decoded record against its signed header. Called by
    /// [`Payload::decode`] after the fields are read. For example, a typed
    /// public key must belong to the header's profile (design.md, "Typed
    /// public keys").
    fn check_header(&self, _header: &SignedHeader) -> Result<(), DecodeError> {
        Ok(())
    }
}

/// The signed header (fields H2 to H4) of a payload.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignedHeader {
    /// The declared profile.
    pub profile: Profile,
    /// The declared signature algorithm.
    pub alg: SigAlgorithm,
    /// The signing key's component Key_IDs, ML-DSA-87 first.
    pub component_key_ids: Vec<KeyId>,
}

impl SignedHeader {
    /// The header for a signature by `pk`: its profile, algorithm and component Key_IDs.
    pub fn for_key(pk: &PublicKey) -> Self {
        Self {
            profile: pk.profile(),
            alg: pk.alg(),
            component_key_ids: pk
                .component_key_ids()
                .into_iter()
                .map(|(_, id)| id)
                .collect(),
        }
    }

    /// Writes H2 to H4.
    pub fn encode_into(&self, e: &mut Encoder) {
        e.bytes(self.profile.id());
        e.bytes(self.alg.id());
        e.list(&self.component_key_ids, |e, id| e.bytes(id.as_bytes()));
    }

    /// Reads H2 to H4.
    ///
    /// [`DecodeError::InvalidValue`] for an unknown profile or algorithm ID, an
    /// algorithm of another profile, a Key_ID that is not 48 bytes, or the
    /// wrong number of Key_IDs for the algorithm.
    pub fn decode_from(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let profile = Profile::from_id(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "profile id",
        })?;
        Self::decode_after_profile(profile, d)
    }

    /// Reads H3 and H4 after H2 (`profile`) has already been read and checked.
    #[doc(hidden)]
    pub fn decode_after_profile(
        profile: Profile,
        d: &mut Decoder<'_>,
    ) -> Result<Self, DecodeError> {
        let alg = SigAlgorithm::from_id(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "algorithm id",
        })?;
        if alg.profile() != profile {
            return Err(DecodeError::InvalidValue {
                field: "algorithm id",
            });
        }
        let component_key_ids = d.list(Decoder::MIN_BYTES_LEN, |d| {
            KeyId::from_slice(d.bytes()?).ok_or(DecodeError::InvalidValue { field: "key id" })
        })?;
        let expected = if alg.is_composite() { 2 } else { 1 };
        if component_key_ids.len() != expected {
            return Err(DecodeError::InvalidValue {
                field: "component key ids",
            });
        }
        Ok(Self {
            profile,
            alg,
            component_key_ids,
        })
    }
}

/// A complete signed payload: the header and the record. Its canonical
/// encoding is exactly the bytes that are signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload<T> {
    /// The signed header.
    pub header: SignedHeader,
    /// The record.
    pub record: T,
}

impl<T: Signable> Canonical for Payload<T> {
    const TAG: DomainTag = T::TAG;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(T::TAG);
        self.header.encode_into(&mut e);
        self.record.encode_fields(&mut e);
        e.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, T::TAG)?;
        let header = SignedHeader::decode_from(&mut d)?;
        let record = T::decode_fields(&mut d)?;
        d.finish()?;
        record.check_header(&header)?;
        Ok(Self { header, record })
    }
}

/// A signed record as stored: the payload bytes and the signature.
pub struct SignedRecord<T> {
    /// The canonical payload bytes that were signed.
    pub payload: Vec<u8>,
    /// The signature over [`payload`](Self::payload).
    pub signature: Signature,
    _t: PhantomData<fn() -> T>,
}

impl<T> fmt::Debug for SignedRecord<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRecord")
            .field("payload_len", &self.payload.len())
            .field("signature_alg", &self.signature.alg())
            .field("signature_len", &self.signature.bytes().len())
            .finish()
    }
}

impl<T> Clone for SignedRecord<T> {
    fn clone(&self) -> Self {
        Self::from_parts(self.payload.clone(), self.signature.clone())
    }
}

impl<T> PartialEq for SignedRecord<T> {
    fn eq(&self, other: &Self) -> bool {
        self.payload == other.payload && self.signature == other.signature
    }
}

impl<T> Eq for SignedRecord<T> {}

impl<T> SignedRecord<T> {
    /// A signed record read from storage. Nothing is checked until
    /// [`verify`](Self::verify) or [`decode_record`](Self::decode_record).
    pub fn from_parts(payload: Vec<u8>, signature: Signature) -> Self {
        Self {
            payload,
            signature,
            _t: PhantomData,
        }
    }

    /// The Entry_ID: `alg` applied to the payload bytes only (Requirements 8.3, 8.4).
    pub fn entry_id(&self, alg: HashAlgorithm) -> Vec<u8> {
        alg.digest(&self.payload)
    }
}

impl<T: Signable> SignedRecord<T> {
    /// Signs `record` with `key` under `profile`.
    ///
    /// The header declares `profile`, the key's algorithm and its component
    /// Key_IDs (Requirement 7.1). [`PrimitiveError::ProfileMismatch`] if the key
    /// belongs to the other profile.
    pub fn sign(record: &T, key: &KeyPair, profile: Profile) -> Result<Self, PrimitiveError> {
        Self::sign_with(record, key.public(), profile, |payload| key.sign(payload))
    }

    /// Signs `record` with a pluggable signing closure for `public` under
    /// `profile`, without requiring raw private key material in memory.
    ///
    /// The header declares `profile`, `public`'s algorithm and its component
    /// Key_IDs. Returns [`PrimitiveError::ProfileMismatch`] if `public` belongs
    /// to another profile or [`SigError::AlgorithmMismatch`] if the produced
    /// signature uses a different algorithm than `public`.
    pub fn sign_with<F>(
        record: &T,
        public: &PublicKey,
        profile: Profile,
        sign_fn: F,
    ) -> Result<Self, PrimitiveError>
    where
        F: FnOnce(&[u8]) -> Result<Signature, PrimitiveError>,
    {
        if public.profile() != profile {
            return Err(PrimitiveError::ProfileMismatch {
                expected: profile,
                found: public.profile().id().to_vec(),
            });
        }
        let payload = encode_payload(&SignedHeader::for_key(public), record)?;
        let signature = sign_fn(&payload)?;
        if signature.alg() != public.alg() {
            return Err(SigError::AlgorithmMismatch.into());
        }
        Ok(Self::from_parts(payload, signature))
    }

    /// Decodes the payload into its record.
    pub fn decode_record(&self) -> Result<T, DecodeError> {
        self.decode_payload().map(|p| p.record)
    }

    /// Decodes the payload into its header and record.
    pub fn decode_payload(&self) -> Result<Payload<T>, DecodeError> {
        Payload::<T>::decode(&self.payload)
    }

    /// Verifies this record under a Verifier configured for `profile`; see [`verify_payload`].
    pub fn verify(&self, profile: Profile, pk: &PublicKey) -> Result<(), PrimitiveError> {
        verify_payload(T::TAG, profile, pk, &self.payload, &self.signature)
    }
}

/// The payload bytes for `record` under `header`, without cloning the record.
fn encode_payload<T: Signable>(
    header: &SignedHeader,
    record: &T,
) -> Result<Vec<u8>, PrimitiveError> {
    let mut e = Encoder::new(T::TAG);
    header.encode_into(&mut e);
    record.encode_fields(&mut e);
    e.finish()
}

/// Checks a signed payload of record type `tag` for a Verifier configured for
/// `profile`. The header is checked first, in this order:
///
/// 1. the tag is `tag` ([`DecodeError::UnknownRecord`] otherwise);
/// 2. the declared profile ID is `profile`'s ([`PrimitiveError::ProfileMismatch`],
///    Requirements 7.5, 7.6);
/// 3. the declared algorithm is the signature's ([`SigError::AlgorithmMismatch`]);
/// 4. the declared component Key_IDs are `pk`'s ([`SigError::KeyIdMismatch`],
///    Requirement 7.3).
///
/// Only then is the signature verified (Requirements 6.8, 7.2, 7.4, 7.7).
pub fn verify_payload(
    tag: DomainTag,
    profile: Profile,
    pk: &PublicKey,
    payload: &[u8],
    sig: &Signature,
) -> Result<(), PrimitiveError> {
    let mut d = Decoder::new(payload, tag)?;
    let declared_profile = d.bytes()?;
    if declared_profile != profile.id() {
        return Err(PrimitiveError::ProfileMismatch {
            expected: profile,
            found: declared_profile.to_vec(),
        });
    }
    let declared_alg = d.bytes()?;
    if declared_alg != sig.alg().id() || sig.alg().profile() != profile {
        return Err(SigError::AlgorithmMismatch.into());
    }
    let declared_ids = d.list(Decoder::MIN_BYTES_LEN, |d| d.bytes())?;
    let expected_ids = pk.component_key_ids();
    if declared_ids.len() != expected_ids.len()
        || declared_ids
            .iter()
            .zip(&expected_ids)
            .any(|(declared, (_, id))| *declared != id.as_bytes().as_slice())
    {
        return Err(SigError::KeyIdMismatch.into());
    }
    verify_signature(pk, payload, sig)?;
    Ok(())
}
