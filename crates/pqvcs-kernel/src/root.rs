//! The root signer interface and Log_Key_Certificates (Requirements 13 and 10.10).
//!
//! A [`RootSigner`] holds a root or release key behind four operations: return
//! the public key, sign a digest, report how many signatures remain, and
//! attest its state. It has no operation that returns a private key or
//! private state (Requirement 13.2), so an HSM-backed signer can replace
//! [`TestRootSigner`] without changing any caller.
//!
//! A [`LogKeyCertificate`] names a Log_Key's Key_ID, Profile and validity
//! period. [`issue_log_key_certificate`] has a root sign it:
//!
//! ```text
//! digest = SHA-384(ROOT_DIGEST tag || enc_bytes(canonical certificate))
//! ```
//!
//! and passes `digest` to [`RootSigner::sign`]. The certificate itself is
//! encoded under `pqvcs/logkeycert/v1`:
//!
//! | # | Field | Type |
//! | --- | --- | --- |
//! | 1 | log Key_ID | bytes (48) |
//! | 2 | log public key | Typed_Public_Key: algorithm ID (bytes), then key (bytes) |
//! | 3 | profile ID | bytes |
//! | 4 | not-before | u64 |
//! | 5 | not-after | u64 |
//! | 6 | root Key_ID | bytes (48) |
//!
//! The decoder rebuilds the log key with the binding its algorithm ID names,
//! never another one, and rejects the certificate unless that key has the
//! stated log Key_ID and belongs to the stated profile (Requirements 5.9, 5.10).
#[cfg(all(debug_assertions, test))]
use std::fmt;

#[cfg(all(debug_assertions, test))]
use crate::crypto::KeyPair;
use crate::crypto::{KeyId, Profile, PublicKey, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError, PrimitiveError};
use crate::hash::HashAlgorithm;

/// How many more signatures a root signer can make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remaining {
    /// There is no limit.
    Unlimited,
    /// Exactly this many signatures are left, for example a stateful hash-based key.
    Count(u64),
}

/// A root signature, with the one-time key index when the signer's scheme has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSignature {
    /// The signature over the digest.
    pub signature: Signature,
    /// The one-time key index used, for stateful schemes. `None` for stateless ones.
    pub one_time_index: Option<u64>,
}

/// A signer's account of its own state. It holds no private key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateAttestation {
    /// What kind of signer made this attestation.
    pub kind: &'static str,
    /// Signatures remaining.
    pub remaining: Remaining,
    /// Signer-specific public detail.
    pub detail: Vec<u8>,
}

/// The interface for root and release keys (Requirement 13.1).
///
/// There is deliberately no method that exports a private key or private
/// state (Requirement 13.2).
pub trait RootSigner {
    /// The root public key.
    fn public_key(&self) -> &PublicKey;
    /// Signs a digest.
    fn sign(&self, digest: &[u8]) -> Result<RootSignature, KernelError>;
    /// How many signatures remain.
    fn remaining_signatures(&self) -> Remaining;
    /// The signer's state attestation.
    fn attest_state(&self) -> StateAttestation;
}

/// A software root signer for tests only: a Default_Profile composite key held
/// in memory (Requirements 13.3 to 13.5).
#[cfg(all(debug_assertions, test))]
pub struct TestRootSigner {
    key: KeyPair,
}

#[cfg(all(debug_assertions, test))]
impl fmt::Debug for TestRootSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `KeyPair`'s Debug prints its Key_ID only (Requirement 14.3).
        f.debug_struct("TestRootSigner")
            .field("key", &self.key)
            .finish()
    }
}

#[cfg(all(debug_assertions, test))]
impl TestRootSigner {
    /// A signer with a fresh Default_Profile composite key.
    ///
    /// `production` is the caller's production flag. [`KernelError::ProductionProfile`]
    /// if it is set: this signer must never run in production (Requirement 13.5).
    pub fn new(production: bool) -> Result<Self, KernelError> {
        if production {
            return Err(KernelError::ProductionProfile);
        }
        Ok(Self {
            key: KeyPair::generate(Profile::Default)?,
        })
    }
}

#[cfg(all(debug_assertions, test))]
impl RootSigner for TestRootSigner {
    fn public_key(&self) -> &PublicKey {
        self.key.public()
    }

    /// Signs `digest` with the composite key (Requirement 13.3).
    fn sign(&self, digest: &[u8]) -> Result<RootSignature, KernelError> {
        Ok(RootSignature {
            signature: self.key.sign(digest)?,
            one_time_index: None,
        })
    }

    /// Always [`Remaining::Unlimited`] (Requirement 13.4).
    fn remaining_signatures(&self) -> Remaining {
        Remaining::Unlimited
    }

    fn attest_state(&self) -> StateAttestation {
        StateAttestation {
            kind: "test-software-root",
            remaining: self.remaining_signatures(),
            detail: Vec::new(),
        }
    }
}

/// A root-signed statement that a key may sign checkpoints for a period.
///
/// The Key_ID and profile are derived from the public key, so a certificate
/// can't name one key and carry another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogKeyCertificate {
    /// The Log_Key's public key.
    pub log_public_key: PublicKey,
    /// Start of the validity period, in milliseconds since the Unix epoch.
    pub not_before: u64,
    /// End of the validity period, in milliseconds since the Unix epoch.
    pub not_after: u64,
    /// The Key_ID of the root key that signs the certificate.
    pub root_key_id: KeyId,
}

impl LogKeyCertificate {
    /// The Log_Key's Key_ID.
    pub fn log_key_id(&self) -> KeyId {
        self.log_public_key.key_id()
    }

    /// The Log_Key's profile.
    pub fn profile(&self) -> Profile {
        self.log_public_key.profile()
    }
}

impl Canonical for LogKeyCertificate {
    const TAG: DomainTag = DomainTag::LOG_KEY_CERT;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(Self::TAG);
        e.bytes(self.log_key_id().as_bytes());
        self.log_public_key.encode_typed_into(&mut e);
        e.bytes(self.profile().id());
        e.u64(self.not_before);
        e.u64(self.not_after);
        e.bytes(self.root_key_id.as_bytes());
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] for a Key_ID that isn't 48 bytes, an
    /// unknown profile, a typed log key with an unknown algorithm or the wrong
    /// length for it, a log key of another profile than the stated one, or a
    /// log key whose Key_ID isn't the stated log Key_ID. The typed key is
    /// checked as it is read; the other values after the whole record is read.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let log_key_id = d.bytes()?;
        let log_public_key = PublicKey::decode_typed_from(&mut d)?;
        let profile = d.bytes()?;
        let not_before = d.u64()?;
        let not_after = d.u64()?;
        let root_key_id = d.bytes()?;
        d.finish()?;
        let invalid = |field| DecodeError::InvalidValue { field };
        let log_key_id = KeyId::from_slice(log_key_id).ok_or(invalid("log key id"))?;
        let profile = Profile::from_id(profile).ok_or(invalid("profile id"))?;
        let root_key_id = KeyId::from_slice(root_key_id).ok_or(invalid("root key id"))?;
        if log_public_key.profile() != profile {
            return Err(invalid("public key profile"));
        }
        if log_public_key.key_id() != log_key_id {
            return Err(invalid("log public key"));
        }
        Ok(Self {
            log_public_key,
            not_before,
            not_after,
            root_key_id,
        })
    }
}

/// The digest a root signs for a certificate: SHA-384 of the `ROOT_DIGEST`-tagged
/// encoding, which is the tag followed by the certificate's canonical bytes as
/// one byte string.
pub fn log_key_certificate_digest(certificate: &[u8]) -> Result<Vec<u8>, KernelError> {
    let mut e = Encoder::new(DomainTag::ROOT_DIGEST);
    e.bytes(certificate);
    Ok(HashAlgorithm::Sha384.digest(&e.finish()?))
}

/// A certificate as issued: its canonical bytes and the root's signature.
///
/// The bytes are kept as signed, so a verifier checks exactly what was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedLogKeyCertificate {
    /// The canonical `pqvcs/logkeycert/v1` bytes.
    pub certificate: Vec<u8>,
    /// The root's signature over [`digest`](Self::digest).
    pub signature: RootSignature,
}

impl SignedLogKeyCertificate {
    /// The digest the root signed.
    pub fn digest(&self) -> Result<Vec<u8>, KernelError> {
        log_key_certificate_digest(&self.certificate)
    }

    /// Decodes the certificate. This does not check the signature.
    pub fn decode_certificate(&self) -> Result<LogKeyCertificate, DecodeError> {
        LogKeyCertificate::decode(&self.certificate)
    }
}

/// Has `root` sign `cert` (Requirement 13.6).
///
/// [`KernelError::Certificate`] if `cert.root_key_id` is not `root`'s Key_ID or
/// the validity period ends before it starts.
pub fn issue_log_key_certificate(
    root: &dyn RootSigner,
    cert: &LogKeyCertificate,
) -> Result<SignedLogKeyCertificate, KernelError> {
    if cert.root_key_id != root.public_key().key_id() {
        return Err(KernelError::Certificate(
            "certificate does not name the signing root key",
        ));
    }
    if cert.not_before > cert.not_after {
        return Err(KernelError::Certificate(
            "validity period ends before it starts",
        ));
    }
    let certificate = cert.encode()?;
    let signature = root.sign(&log_key_certificate_digest(&certificate)?)?;
    Ok(SignedLogKeyCertificate {
        certificate,
        signature,
    })
}
