//! Checkpoints, batch closes and Merkle proofs over a log (Requirements 9.1,
//! 9.7, 10.9 and 10.10).
//!
//! A [`Checkpoint`] is a signed statement by the Log_Key that, at a given
//! time, the log had a given size and Merkle root. It is encoded under
//! `pqvcs/checkpoint/v1`, after the signed header every signed record starts
//! with:
//!
//! | # | Field | Type |
//! | --- | --- | --- |
//! | 1 | log ID | bytes |
//! | 2 | tree size | u64 |
//! | 3 | root hash | bytes |
//! | 4 | time | u64, milliseconds since the Unix epoch |
//! | 5 | log Key_ID | bytes (48) |
//!
//! [`ActionLog::close_batch`] signs one with the Log_Key. [`verify_checkpoint`]
//! accepts it only under a Log_Key_Certificate signed by the expected root.
//! Callers verifying multiple checkpoints under one certificate can verify the
//! certificate once into a [`VerifiedLogKeyCertificate`] (or wrap it in a
//! [`CheckpointVerifier`]) to reuse the decoded certificate, parsed log key,
//! and verification scratch state across checkpoints.
//! It does not compare the root hash with a tree; the caller holds the tree
//! and does that (design.md, "Checkpoints and root signer").
use super::authorize::check_header_binding;
use super::{ActionLog, LogStorage};
use crate::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use crate::crypto::{verify_signature, KeyId, KeyPair, Profile, PublicKey};
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};
use crate::record::{Signable, SignedRecord};
use crate::root::{LogKeyCertificate, SignedLogKeyCertificate};

/// What a Log_Key signs when a batch is closed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Checkpoint {
    /// The ID of the log the checkpoint is for.
    pub log_id: Vec<u8>,
    /// The number of entries the root covers.
    pub tree_size: u64,
    /// The Merkle root over the first `tree_size` entries.
    pub root_hash: Vec<u8>,
    /// The time the batch was closed, in milliseconds since the Unix epoch.
    pub time: u64,
    /// The Key_ID of the Log_Key that signs the checkpoint.
    pub log_key_id: KeyId,
}

impl Signable for Checkpoint {
    const TAG: DomainTag = DomainTag::CHECKPOINT;

    fn encode_fields(&self, e: &mut Encoder) {
        e.bytes(&self.log_id);
        e.u64(self.tree_size);
        e.bytes(&self.root_hash);
        e.u64(self.time);
        e.bytes(self.log_key_id.as_bytes());
    }

    /// [`DecodeError::InvalidValue`] if the log Key_ID isn't 48 bytes.
    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let log_id = d.bytes()?.to_vec();
        let tree_size = d.u64()?;
        let root_hash = d.bytes()?.to_vec();
        let time = d.u64()?;
        let log_key_id = KeyId::from_slice(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "log key id",
        })?;
        Ok(Self {
            log_id,
            tree_size,
            root_hash,
            time,
            log_key_id,
        })
    }
}

impl<S: LogStorage> ActionLog<S> {
    /// Validates `log_key`'s profile and snapshots the current durable prefix
    /// `(tree_size, root_hash, time)` as an unsigned [`Checkpoint`].
    pub(crate) fn snapshot_checkpoint(&self, log_key: &KeyPair) -> Result<Checkpoint, KernelError> {
        if log_key.profile() != self.profile() {
            return Err(KernelError::ProfileMismatch {
                expected: self.profile(),
                found: log_key.profile().id().to_vec(),
            });
        }
        let tree_size = self.tree().len();
        Ok(Checkpoint {
            log_id: self.log_id().to_vec(),
            tree_size,
            root_hash: self.tree().root(tree_size)?,
            time: self.clock_now(),
            log_key_id: log_key.key_id(),
        })
    }

    /// Closes a batch: signs the log ID, the current tree size and root, and
    /// the clock's time with `log_key` (Requirement 10.9).
    ///
    /// The Log_Key's profile must be the log's profile: a key of the other
    /// profile is [`KernelError::ProfileMismatch`] (`expected` is the log's
    /// profile, `found` the key's profile ID), and nothing is signed. Switching
    /// profiles is M7 work. An empty log gives a checkpoint of size 0 over the
    /// RFC 9162 empty-tree root. Works on repo and identity logs alike.
    pub fn close_batch(
        &mut self,
        log_key: &KeyPair,
    ) -> Result<SignedRecord<Checkpoint>, KernelError> {
        let checkpoint = self.snapshot_checkpoint(log_key)?;
        Ok(SignedRecord::sign(&checkpoint, log_key, self.profile())?)
    }

    /// The RFC 9162 audit path for the leaf at `index` in the tree of the first
    /// `tree_size` entries (Requirement 10.3).
    pub fn inclusion_proof(&self, index: u64, tree_size: u64) -> Result<Vec<Vec<u8>>, KernelError> {
        Ok(self.tree().inclusion_proof(index, tree_size)?)
    }

    /// The RFC 9162 consistency proof between the trees of the first `old_size`
    /// and `new_size` entries (Requirement 10.6).
    pub fn consistency_proof(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Result<Vec<Vec<u8>>, KernelError> {
        Ok(self.tree().consistency_proof(old_size, new_size)?)
    }
}

/// A root-verified [`LogKeyCertificate`] paired with its pre-parsed
/// cryptographic verification key.
///
/// Construct via [`VerifiedLogKeyCertificate::verify`], which runs the root
/// signature and root Key_ID checks once and caches the parsed log public key.
/// The resulting handle is immutable and `Send + Sync`, so worker threads can
/// share one instance and verify checkpoints concurrently with per-thread
/// [`VerifyScratch`] state via [`verify_checkpoint_with_scratch`](Self::verify_checkpoint_with_scratch).
#[derive(Debug)]
pub struct VerifiedLogKeyCertificate {
    certificate: LogKeyCertificate,
    parsed_key: ParsedVerifyKey,
}

impl VerifiedLogKeyCertificate {
    /// Verifies `cert` against `expected_root` under `expected_root_profile`
    /// and caches the decoded certificate and parsed log verification key.
    ///
    /// Runs step 1 of [`verify_checkpoint`] in exact order:
    ///
    /// 1. `expected_root.profile() == expected_root_profile`
    ///    ([`KernelError::ProfileMismatch`]);
    /// 2. the root signature over `cert.digest()` verifies
    ///    ([`KernelError::Signature`]);
    /// 3. `cert` decodes as a [`LogKeyCertificate`] ([`KernelError::Decode`]);
    /// 4. `certificate.root_key_id == expected_root.key_id()`
    ///    ([`KernelError::Certificate`]).
    pub fn verify(
        cert: &SignedLogKeyCertificate,
        expected_root: &PublicKey,
        expected_root_profile: Profile,
    ) -> Result<Self, KernelError> {
        if expected_root.profile() != expected_root_profile {
            return Err(KernelError::ProfileMismatch {
                expected: expected_root_profile,
                found: expected_root.profile().id().to_vec(),
            });
        }
        verify_signature(expected_root, &cert.digest()?, &cert.signature.signature)?;
        let certificate = cert.decode_certificate()?;
        if certificate.root_key_id != expected_root.key_id() {
            return Err(KernelError::Certificate(
                "certificate names another root key",
            ));
        }
        let parsed_key = ParsedVerifyKey::from_public_key(&certificate.log_public_key);
        Ok(Self {
            certificate,
            parsed_key,
        })
    }

    /// The decoded [`LogKeyCertificate`].
    pub fn certificate(&self) -> &LogKeyCertificate {
        &self.certificate
    }

    /// The certified Log_Key's Key_ID.
    pub fn log_key_id(&self) -> KeyId {
        self.parsed_key.key_id()
    }

    /// The certified Log_Key's profile.
    pub fn profile(&self) -> Profile {
        self.certificate.profile()
    }

    /// Start of the certificate's validity period, in milliseconds since the Unix epoch.
    pub fn not_before(&self) -> u64 {
        self.certificate.not_before
    }

    /// End of the certificate's validity period, in milliseconds since the Unix epoch.
    pub fn not_after(&self) -> u64 {
        self.certificate.not_after
    }

    /// The Key_ID of the root key that signed this certificate.
    pub fn root_key_id(&self) -> KeyId {
        self.certificate.root_key_id
    }

    /// Verifies `cp` under this verified certificate, allocating a temporary
    /// [`VerifyScratch`] for this call.
    ///
    /// Runs steps 2–4 of [`verify_checkpoint`] in exact order without
    /// re-verifying the root certificate or re-parsing the log public key.
    pub fn verify_checkpoint(&self, cp: &SignedRecord<Checkpoint>) -> Result<(), KernelError> {
        let mut scratch = VerifyScratch::new()?;
        self.verify_checkpoint_with_scratch(&mut scratch, cp)
    }

    /// Verifies `cp` under this verified certificate using caller-owned
    /// [`VerifyScratch`] state.
    ///
    /// Runs steps 2–4 of [`verify_checkpoint`] in exact order:
    ///
    /// 2. decodes `Payload<Checkpoint>` once and checks the checkpoint's
    ///    `log_key_id` matches [`log_key_id`](Self::log_key_id)
    ///    ([`KernelError::Certificate`]);
    /// 3. checks `not_before <= time <= not_after`
    ///    ([`KernelError::Certificate`]);
    /// 4. checks the header profile, algorithm, and component Key_ID bindings,
    ///    then verifies the checkpoint signature with the cached parsed key
    ///    ([`KernelError::ProfileMismatch`], [`KernelError::Signature`]).
    pub fn verify_checkpoint_with_scratch(
        &self,
        scratch: &mut VerifyScratch,
        cp: &SignedRecord<Checkpoint>,
    ) -> Result<(), KernelError> {
        // 2. The Log_Key.
        let payload = cp.decode_payload()?;
        if self.log_key_id() != payload.record.log_key_id {
            return Err(KernelError::Certificate(
                "certificate names another log key",
            ));
        }
        // 3. The validity period.
        if payload.record.time < self.certificate.not_before
            || payload.record.time > self.certificate.not_after
        {
            return Err(KernelError::Certificate(
                "checkpoint time is outside the certificate's validity period",
            ));
        }
        // 4. The checkpoint's signature.
        if payload.header.profile != self.profile() {
            return Err(KernelError::ProfileMismatch {
                expected: self.profile(),
                found: payload.header.profile.id().to_vec(),
            });
        }
        check_header_binding(&payload.header, &self.parsed_key, &cp.signature)?;
        self.parsed_key
            .verify_signature(scratch, &cp.payload, &cp.signature)?;
        Ok(())
    }
}

/// Stateful single-thread checkpoint verifier that holds a
/// [`VerifiedLogKeyCertificate`] and an owned [`VerifyScratch`].
///
/// Use this when verifying a stream of checkpoints under one active
/// certificate on a single thread to avoid repeating root verification,
/// key parsing, and scratch allocation on each checkpoint.
#[derive(Debug)]
pub struct CheckpointVerifier {
    certificate: VerifiedLogKeyCertificate,
    scratch: VerifyScratch,
}

impl CheckpointVerifier {
    /// Creates a verifier from an already-verified [`VerifiedLogKeyCertificate`].
    pub fn new(certificate: VerifiedLogKeyCertificate) -> Result<Self, KernelError> {
        Ok(Self {
            certificate,
            scratch: VerifyScratch::new()?,
        })
    }

    /// Verifies `cert` against `expected_root` under `expected_root_profile`
    /// and returns a ready-to-use [`CheckpointVerifier`].
    pub fn from_certificate(
        cert: &SignedLogKeyCertificate,
        expected_root: &PublicKey,
        expected_root_profile: Profile,
    ) -> Result<Self, KernelError> {
        let verified =
            VerifiedLogKeyCertificate::verify(cert, expected_root, expected_root_profile)?;
        Self::new(verified)
    }

    /// Verifies `cp` using the cached certificate, parsed log key, and owned
    /// verification scratch state.
    pub fn verify(&mut self, cp: &SignedRecord<Checkpoint>) -> Result<(), KernelError> {
        self.certificate
            .verify_checkpoint_with_scratch(&mut self.scratch, cp)
    }

    /// The underlying [`VerifiedLogKeyCertificate`].
    pub fn verified_certificate(&self) -> &VerifiedLogKeyCertificate {
        &self.certificate
    }

    /// Consumes this verifier and returns its [`VerifiedLogKeyCertificate`].
    pub fn into_verified_certificate(self) -> VerifiedLogKeyCertificate {
        self.certificate
    }
}

/// Checks a checkpoint against its Log_Key_Certificate (Requirement 10.10).
///
/// In order:
///
/// 1. `cert` is signed by `expected_root`: [`KernelError::ProfileMismatch`] if
///    the key isn't of `expected_root_profile`, [`KernelError::Signature`] if
///    the root's signature over the certificate digest fails, a decode error
///    if the signed certificate bytes don't decode, and
///    [`KernelError::Certificate`] if it names another root key;
/// 2. the certificate's log Key_ID is the checkpoint's ([`KernelError::Certificate`]);
/// 3. `not_before <= time <= not_after` ([`KernelError::Certificate`]);
/// 4. the checkpoint's signature verifies under the certificate's log key and
///    profile, with the usual header checks ([`KernelError::ProfileMismatch`],
///    [`KernelError::Signature`]).
///
/// The checkpoint's root hash is not compared with any tree here.
///
/// For verifying multiple checkpoints under the same certificate, prefer
/// [`VerifiedLogKeyCertificate`] or [`CheckpointVerifier`].
pub fn verify_checkpoint(
    cp: &SignedRecord<Checkpoint>,
    cert: &SignedLogKeyCertificate,
    expected_root: &PublicKey,
    expected_root_profile: Profile,
) -> Result<(), KernelError> {
    let verified = VerifiedLogKeyCertificate::verify(cert, expected_root, expected_root_profile)?;
    verified.verify_checkpoint(cp)
}
