//! Scope-bound backup sealing and quarantine restore controls.
//!
//! This module stores ciphertext and authenticated metadata only. Plaintext
//! data keys, manifest signing keys, safety-floor signing keys, and the
//! separate backup copy are supplied through external custody adapters.

use std::{error::Error, fmt};

use pqvcs_server_error::StorageFailure;

#[cfg(feature = "postgres")]
use crate::pool::{DurableTx, PooledClient};
use crate::{sha384, MAX_ID_BYTES, MAX_RECORD_BYTES};
#[cfg(feature = "postgres")]
use crate::{PgHostedStore, CORRUPT};

/// Maximum encrypted snapshot, journal entry payload, or wrapped-key size.
pub const MAX_RECOVERY_BYTES: usize = MAX_RECORD_BYTES;
/// Maximum number of journal entries replayed by one restore.
pub const MAX_RECOVERY_JOURNAL_ENTRIES: usize = 65_536;
#[cfg(feature = "postgres")]
const MAX_STORED_JOURNAL_ENTRY_BYTES: usize = MAX_RECOVERY_BYTES + 1_024;
const MANIFEST_TAG: &[u8] = b"pqvcs/hosted-store/snapshot-manifest/v1\0";
const JOURNAL_TAG: &[u8] = b"pqvcs/hosted-store/journal-entry/v1\0";
const JOURNAL_AAD_TAG: &[u8] = b"pqvcs/hosted-store/journal-aad/v1\0";
const SNAPSHOT_AAD_TAG: &[u8] = b"pqvcs/hosted-store/snapshot-aad/v1\0";
const HEAD_TAG: &[u8] = b"pqvcs/hosted-store/journal-head/v1\0";
const EVIDENCE_TAG: &[u8] = b"pqvcs/hosted-store/restore-evidence/v1\0";
const SIGNATURE_LIMIT: usize = 16_384;

#[cfg(any(feature = "postgres", test))]
pub(crate) const RECOVERY_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_heads (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48),
 sequence BIGINT NOT NULL CHECK(sequence>=0), hash BYTEA NOT NULL CHECK(octet_length(hash)=48),
 writer_fence BIGINT NOT NULL CHECK(writer_fence>=0), PRIMARY KEY(scope_key));
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_journal (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), sequence BIGINT NOT NULL CHECK(sequence>0),
 entry_hash BYTEA NOT NULL CHECK(octet_length(entry_hash)=48), entry BYTEA NOT NULL CHECK(octet_length(entry)>0),
 custody_receipt BYTEA NOT NULL CHECK(octet_length(custody_receipt)>0), PRIMARY KEY(scope_key,sequence));
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_journal_digests (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48),
 coverage_digest BYTEA NOT NULL CHECK(octet_length(coverage_digest)=48),
 sequence BIGINT NOT NULL CHECK(sequence>0), PRIMARY KEY(scope_key,coverage_digest));
CREATE INDEX IF NOT EXISTS recovery_journal_digests_scope_sequence_idx
 ON pqvcs_hosted_store.recovery_journal_digests (scope_key,sequence);
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_snapshots (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), snapshot_id BYTEA NOT NULL CHECK(octet_length(snapshot_id)=48),
 sequence BIGINT NOT NULL CHECK(sequence>=0), key_version BIGINT NOT NULL CHECK(key_version>0),
 manifest BYTEA NOT NULL CHECK(octet_length(manifest)>0), signature BYTEA NOT NULL CHECK(octet_length(signature)>0),
 ciphertext BYTEA NOT NULL CHECK(octet_length(ciphertext)>0), custody_receipt BYTEA NOT NULL CHECK(octet_length(custody_receipt)>0),
 PRIMARY KEY(scope_key,snapshot_id));
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_keys (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), version BIGINT NOT NULL CHECK(version>0),
 previous_version BIGINT NOT NULL CHECK(previous_version>=0), wrapped_key BYTEA NOT NULL CHECK(octet_length(wrapped_key)>0),
 custody_receipt BYTEA NOT NULL CHECK(octet_length(custody_receipt)>0), PRIMARY KEY(scope_key,version));
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_restores (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), restore_id BYTEA NOT NULL CHECK(octet_length(restore_id)>0),
 snapshot_id BYTEA NOT NULL CHECK(octet_length(snapshot_id)=48), sequence BIGINT, fence BIGINT NOT NULL CHECK(fence>0),
 key_version BIGINT, status SMALLINT NOT NULL CHECK(status IN (0,1)), evidence_digest BYTEA,
 CHECK(evidence_digest IS NULL OR octet_length(evidence_digest)=48), PRIMARY KEY(scope_key,restore_id));
";

/// One monotonic safety floor and its digest at that revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyFloor {
    /// Monotonic revision or sequence at the floor.
    pub revision: u64,
    /// SHA-384 digest binding the exact state at this revision.
    pub digest: [u8; 48],
}

impl SafetyFloor {
    fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.digest);
    }
}

/// Independently tracked policy, roster, publication, writer, deletion,
/// revocation, and cancellation high-water marks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyFloors {
    /// Highest accepted policy revision.
    pub policy: SafetyFloor,
    /// Highest accepted roster epoch.
    pub roster: SafetyFloor,
    /// Highest accepted publication sequence.
    pub publication: SafetyFloor,
    /// Highest committed writer fence.
    pub writer_fence: SafetyFloor,
    /// Highest deletion or tombstone sequence.
    pub deletion: SafetyFloor,
    /// Highest revocation sequence.
    pub revocation: SafetyFloor,
    /// Highest cancellation sequence.
    pub cancellation: SafetyFloor,
}

impl SafetyFloors {
    fn encode(self, out: &mut Vec<u8>) {
        self.policy.encode(out);
        self.roster.encode(out);
        self.publication.encode(out);
        self.writer_fence.encode(out);
        self.deletion.encode(out);
        self.revocation.encode(out);
        self.cancellation.encode(out);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, RecoveryError> {
        Ok(Self {
            policy: reader.floor()?,
            roster: reader.floor()?,
            publication: reader.floor()?,
            writer_fence: reader.floor()?,
            deletion: reader.floor()?,
            revocation: reader.floor()?,
            cancellation: reader.floor()?,
        })
    }

    /// Creates the all-zero genesis floor set.
    pub const fn zero() -> Self {
        const ZERO: SafetyFloor = SafetyFloor {
            revision: 0,
            digest: [0; 48],
        };
        Self {
            policy: ZERO,
            roster: ZERO,
            publication: ZERO,
            writer_fence: ZERO,
            deletion: ZERO,
            revocation: ZERO,
            cancellation: ZERO,
        }
    }

    /// Returns true when each recovered revision covers the required revision.
    /// Equal revisions must have equal digests; higher revisions rely on the
    /// separately verified, contiguous committed journal.
    pub fn covers(self, required: Self) -> bool {
        covers(self.policy, required.policy)
            && covers(self.roster, required.roster)
            && covers(self.publication, required.publication)
            && covers(self.writer_fence, required.writer_fence)
            && covers(self.deletion, required.deletion)
            && covers(self.revocation, required.revocation)
            && covers(self.cancellation, required.cancellation)
    }
}

fn covers(got: SafetyFloor, required: SafetyFloor) -> bool {
    got.revision > required.revision
        || (got.revision == required.revision && got.digest == required.digest)
}

/// A signed safety-floor statement obtained from an independent source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSafetyFloors {
    /// Exact scope digest covered by the statement.
    pub scope: [u8; 48],
    /// Independently recorded safety floors.
    pub floors: SafetyFloors,
    /// Opaque signature package.
    pub signature: Vec<u8>,
}

impl SignedSafetyFloors {
    /// Canonical bytes covered by the signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"pqvcs/hosted-store/safety-floors/v1\0".to_vec();
        out.extend_from_slice(&self.scope);
        self.floors.encode(&mut out);
        out
    }
}

/// Signature verification against independently configured floor pins.
pub trait SafetyFloorAuthenticator {
    /// Verifies the exact canonical floor statement.
    fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool;
}

/// A safety-floor statement whose signature and scope have been checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedSafetyFloors {
    scope: [u8; 48],
    floors: SafetyFloors,
}

impl AuthenticatedSafetyFloors {
    /// Verifies the statement against its expected scope and configured pins.
    pub fn verify<V: SafetyFloorAuthenticator + ?Sized>(
        statement: &SignedSafetyFloors,
        expected_scope: [u8; 48],
        verifier: &V,
    ) -> Result<Self, RecoveryError> {
        if statement.scope != expected_scope {
            return Err(RecoveryError::ScopeMismatch);
        }
        if statement.signature.is_empty()
            || statement.signature.len() > SIGNATURE_LIMIT
            || !verifier.verify(&statement.signing_bytes(), &statement.signature)
        {
            return Err(RecoveryError::InvalidSignature);
        }
        Ok(Self {
            scope: expected_scope,
            floors: statement.floors,
        })
    }

    /// Returns the verified scope digest.
    pub const fn scope(&self) -> &[u8; 48] {
        &self.scope
    }

    /// Returns the verified floors.
    pub const fn floors(&self) -> SafetyFloors {
        self.floors
    }
}

/// External key-custody and authenticated-encryption boundary.
/// Implementations must enforce scope and key version on every operation and
/// refuse missing, revoked, or retired keys.
pub trait RecoveryKeyCustody {
    /// Returns the active data-key version for this scope.
    fn active_key_version(&self, scope: &[u8; 48]) -> Result<u64, RecoveryError>;
    /// Reports whether this exact scoped key is available for decryption.
    fn key_available(&self, scope: &[u8; 48], version: u64) -> bool;
    /// Encrypts using authenticated associated data and a scoped key.
    fn encrypt(
        &self,
        scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError>;
    /// Authenticates and decrypts using the exact scoped key version.
    fn decrypt(
        &self,
        scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError>;
    /// Rewraps a scoped data key without returning its plaintext bytes.
    fn rotate_key(
        &self,
        scope: &[u8; 48],
        previous_version: u64,
        next_version: u64,
    ) -> Result<WrappedRecoveryKey, RecoveryError>;
}

/// Wrapped data-key version and receipt from separate key custody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedRecoveryKey {
    /// Scope digest for this key.
    pub scope: [u8; 48],
    /// Prior version, or zero for initial enrollment.
    pub previous_version: u64,
    /// New version; must be previous plus one.
    pub version: u64,
    /// Opaque KMS/HSM wrapped key envelope.
    pub wrapped_key: Vec<u8>,
    /// Separate-custody receipt.
    pub custody_receipt: Vec<u8>,
}

/// Signing and verification boundary for snapshot manifests.
pub trait RecoveryManifestAuthenticator {
    /// Signs the canonical manifest using an independently controlled key.
    fn sign(&self, scope: &[u8; 48], manifest: &[u8]) -> Result<Vec<u8>, RecoveryError>;
    /// Verifies the exact canonical manifest under configured custody pins.
    fn verify(&self, scope: &[u8; 48], manifest: &[u8], signature: &[u8]) -> bool;
}

/// Canonical metadata binding one encrypted snapshot to a scope and journal head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotManifest {
    /// Exact scope digest.
    pub scope: [u8; 48],
    /// Snapshot format version.
    pub schema_version: u64,
    /// Last committed journal sequence represented.
    pub sequence: u64,
    /// Scoped encryption key version.
    pub key_version: u64,
    /// Exact encrypted payload length.
    pub ciphertext_len: u64,
    /// SHA-384 digest of the encrypted payload.
    pub ciphertext_digest: [u8; 48],
    /// Journal hash-chain head at the snapshot sequence.
    pub journal_head: [u8; 48],
    /// Safety floors represented by the snapshot.
    pub floors: SafetyFloors,
}

impl SnapshotManifest {
    /// Encodes the exact fixed-width version-one representation.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = MANIFEST_TAG.to_vec();
        out.extend_from_slice(&self.scope);
        out.extend_from_slice(&self.schema_version.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.key_version.to_be_bytes());
        out.extend_from_slice(&self.ciphertext_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext_digest);
        out.extend_from_slice(&self.journal_head);
        self.floors.encode(&mut out);
        out
    }

    /// Decodes a canonical v1 manifest and rejects trailing or unsupported fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecoveryError> {
        let mut reader = Reader::new(bytes);
        if reader.take(MANIFEST_TAG.len())? != MANIFEST_TAG {
            return Err(RecoveryError::Malformed("manifest tag"));
        }
        let scope = reader.array()?;
        let schema_version = reader.u64()?;
        let sequence = reader.u64()?;
        let key_version = reader.u64()?;
        let ciphertext_len = reader.u64()?;
        let ciphertext_digest = reader.array()?;
        let journal_head = reader.array()?;
        let floors = SafetyFloors::decode(&mut reader)?;
        if !reader.done() || schema_version != 1 || key_version == 0 {
            return Err(RecoveryError::Malformed("manifest fields"));
        }
        Ok(Self {
            scope,
            schema_version,
            sequence,
            key_version,
            ciphertext_len,
            ciphertext_digest,
            journal_head,
            floors,
        })
    }

    /// Content-addressed identifier for this exact manifest.
    pub fn id(&self) -> [u8; 48] {
        sha384(&self.canonical_bytes())
    }
}

/// Encrypted snapshot and independent custody signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSnapshot {
    /// Canonical snapshot manifest.
    pub manifest: SnapshotManifest,
    /// Separate-custody signature over the manifest bytes.
    pub signature: Vec<u8>,
    /// AEAD ciphertext; plaintext is never stored by this crate.
    pub ciphertext: Vec<u8>,
}

impl SealedSnapshot {
    /// Encrypts and signs one consistent snapshot using external custody adapters.
    #[allow(clippy::too_many_arguments)]
    pub fn seal<K: RecoveryKeyCustody + ?Sized, A: RecoveryManifestAuthenticator + ?Sized>(
        scope: [u8; 48],
        sequence: u64,
        journal_head: [u8; 48],
        key_version: u64,
        floors: SafetyFloors,
        plaintext: &[u8],
        keys: &K,
        auth: &A,
    ) -> Result<Self, RecoveryError> {
        check_bytes(plaintext)?;
        if key_version == 0
            || keys.active_key_version(&scope)? != key_version
            || !keys.key_available(&scope, key_version)
        {
            return Err(RecoveryError::KeyUnavailable);
        }
        let ciphertext = keys.encrypt(
            &scope,
            key_version,
            &snapshot_aad(&scope, sequence, key_version),
            plaintext,
        )?;
        check_bytes(&ciphertext)?;
        let manifest = SnapshotManifest {
            scope,
            schema_version: 1,
            sequence,
            key_version,
            ciphertext_len: u64::try_from(ciphertext.len())
                .map_err(|_| RecoveryError::Malformed("ciphertext length"))?,
            ciphertext_digest: sha384(&ciphertext),
            journal_head,
            floors,
        };
        let signature = auth.sign(&scope, &manifest.canonical_bytes())?;
        if signature.is_empty() || signature.len() > SIGNATURE_LIMIT {
            return Err(RecoveryError::Malformed("manifest signature"));
        }
        Ok(Self {
            manifest,
            signature,
            ciphertext,
        })
    }

    /// Rereads manifest invariants and authenticates the ciphertext before decryption.
    pub fn open<K: RecoveryKeyCustody + ?Sized, A: RecoveryManifestAuthenticator + ?Sized>(
        &self,
        expected_scope: &[u8; 48],
        keys: &K,
        auth: &A,
    ) -> Result<Vec<u8>, RecoveryError> {
        let bytes = self.manifest.canonical_bytes();
        if SnapshotManifest::decode(&bytes)? != self.manifest
            || &self.manifest.scope != expected_scope
        {
            return Err(RecoveryError::ScopeMismatch);
        }
        if self.ciphertext.is_empty()
            || self.ciphertext.len() > MAX_RECOVERY_BYTES
            || u64::try_from(self.ciphertext.len()).ok() != Some(self.manifest.ciphertext_len)
            || sha384(&self.ciphertext) != self.manifest.ciphertext_digest
        {
            return Err(RecoveryError::CorruptManifest);
        }
        if self.signature.is_empty()
            || self.signature.len() > SIGNATURE_LIMIT
            || !auth.verify(expected_scope, &bytes, &self.signature)
        {
            return Err(RecoveryError::InvalidSignature);
        }
        if !keys.key_available(expected_scope, self.manifest.key_version) {
            return Err(RecoveryError::KeyUnavailable);
        }
        let plaintext = keys.decrypt(
            expected_scope,
            self.manifest.key_version,
            &snapshot_aad(
                expected_scope,
                self.manifest.sequence,
                self.manifest.key_version,
            ),
            &self.ciphertext,
        )?;
        check_bytes(&plaintext)?;
        Ok(plaintext)
    }
}

/// One encrypted ordered record from the committed journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedJournalEntry {
    /// Exact hosted scope digest.
    pub scope: [u8; 48],
    /// Strictly increasing committed sequence.
    pub sequence: u64,
    /// Scoped data-key version used for encryption.
    pub key_version: u64,
    /// Hash of the preceding committed entry or scope genesis.
    pub previous_hash: [u8; 48],
    /// High-water marks after applying this committed entry.
    pub floors: SafetyFloors,
    /// Encrypted committed state transition and required bytes.
    pub ciphertext: Vec<u8>,
    /// SHA-384 of the canonical header and ciphertext.
    pub entry_hash: [u8; 48],
}

impl SealedJournalEntry {
    /// Encrypts a committed journal payload and binds it to its sequence and predecessor.
    pub fn seal<K: RecoveryKeyCustody + ?Sized>(
        scope: [u8; 48],
        sequence: u64,
        previous_hash: [u8; 48],
        key_version: u64,
        floors: SafetyFloors,
        plaintext: &[u8],
        keys: &K,
    ) -> Result<Self, RecoveryError> {
        check_bytes(plaintext)?;
        if sequence == 0
            || key_version == 0
            || keys.active_key_version(&scope)? != key_version
            || !keys.key_available(&scope, key_version)
        {
            return Err(RecoveryError::KeyUnavailable);
        }
        let aad = journal_aad(&scope, sequence, key_version, &previous_hash, floors);
        let ciphertext = keys.encrypt(&scope, key_version, &aad, plaintext)?;
        check_bytes(&ciphertext)?;
        let mut entry = Self {
            scope,
            sequence,
            key_version,
            previous_hash,
            floors,
            ciphertext,
            entry_hash: [0; 48],
        };
        entry.entry_hash = sha384(&entry.canonical_bytes());
        Ok(entry)
    }

    /// Canonical bytes hashed into the ordered journal chain.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = JOURNAL_TAG.to_vec();
        out.extend_from_slice(&self.scope);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.key_version.to_be_bytes());
        out.extend_from_slice(&self.previous_hash);
        self.floors.encode(&mut out);
        out.extend_from_slice(&(self.ciphertext.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decodes a canonical journal entry and recomputes its chain hash.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecoveryError> {
        let mut reader = Reader::new(bytes);
        if reader.take(JOURNAL_TAG.len())? != JOURNAL_TAG {
            return Err(RecoveryError::Malformed("journal tag"));
        }
        let scope = reader.array()?;
        let sequence = reader.u64()?;
        let key_version = reader.u64()?;
        let previous_hash = reader.array()?;
        let floors = SafetyFloors::decode(&mut reader)?;
        let ciphertext_len = reader.u64()?;
        if ciphertext_len == 0 || ciphertext_len > MAX_RECOVERY_BYTES as u64 {
            return Err(RecoveryError::Malformed("journal ciphertext length"));
        }
        let ciphertext = reader
            .take(
                usize::try_from(ciphertext_len)
                    .map_err(|_| RecoveryError::Malformed("journal ciphertext length"))?,
            )?
            .to_vec();
        if !reader.done() || sequence == 0 || key_version == 0 {
            return Err(RecoveryError::Malformed("journal fields"));
        }
        let mut entry = Self {
            scope,
            sequence,
            key_version,
            previous_hash,
            floors,
            ciphertext,
            entry_hash: [0; 48],
        };
        entry.entry_hash = sha384(&entry.canonical_bytes());
        Ok(entry)
    }

    /// Verifies hash and AEAD binding, then returns the committed payload.
    pub fn open<K: RecoveryKeyCustody + ?Sized>(
        &self,
        expected_scope: &[u8; 48],
        keys: &K,
    ) -> Result<Vec<u8>, RecoveryError> {
        if &self.scope != expected_scope {
            return Err(RecoveryError::ScopeMismatch);
        }
        if self.sequence == 0
            || self.key_version == 0
            || self.ciphertext.is_empty()
            || self.ciphertext.len() > MAX_RECOVERY_BYTES
        {
            return Err(RecoveryError::Malformed("journal fields"));
        }
        if sha384(&self.canonical_bytes()) != self.entry_hash {
            return Err(RecoveryError::JournalConflict {
                sequence: self.sequence,
            });
        }
        if !keys.key_available(expected_scope, self.key_version) {
            return Err(RecoveryError::KeyUnavailable);
        }
        let clear = keys.decrypt(
            expected_scope,
            self.key_version,
            &journal_aad(
                expected_scope,
                self.sequence,
                self.key_version,
                &self.previous_hash,
                self.floors,
            ),
            &self.ciphertext,
        )?;
        check_bytes(&clear)?;
        Ok(clear)
    }
}

/// Hash-chain head for one scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryJournalHead {
    /// Last committed sequence.
    pub sequence: u64,
    /// Hash of the last committed record, or scope genesis at sequence zero.
    pub hash: [u8; 48],
}

/// Opaque, bounded reference to a durable copy in independent custody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyReceipt(Vec<u8>);

impl CustodyReceipt {
    /// Creates a nonempty bounded receipt returned by an independent custodian.
    pub fn new(bytes: Vec<u8>) -> Result<Self, RecoveryError> {
        if bytes.is_empty() || bytes.len() > SIGNATURE_LIMIT {
            return Err(RecoveryError::CustodyUnavailable);
        }
        Ok(Self(bytes))
    }

    /// Returns opaque receipt bytes for storage in the audit trail.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Separate failure-domain storage. Successful writes must be durable before
/// return, and reads must return the exact bytes just written.
pub trait IndependentRecoveryCustodian {
    /// Stores one sealed snapshot in the independent recovery domain.
    fn store_snapshot(&self, snapshot: &SealedSnapshot) -> Result<CustodyReceipt, RecoveryError>;
    /// Reads a snapshot by exact scope and manifest digest.
    fn read_snapshot(
        &self,
        scope: &[u8; 48],
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, RecoveryError>;
    /// Stores one committed journal entry in the independent recovery domain.
    fn store_journal_entry(
        &self,
        entry: &SealedJournalEntry,
    ) -> Result<CustodyReceipt, RecoveryError>;
    /// Reads an exact bounded journal interval.
    fn read_journal(
        &self,
        scope: &[u8; 48],
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, RecoveryError>;
    /// Returns the independent committed journal head.
    fn journal_head(&self, scope: &[u8; 48]) -> Result<RecoveryJournalHead, RecoveryError>;
    /// Returns latest signed high-water marks.
    fn safety_floors(&self, scope: &[u8; 48]) -> Result<SignedSafetyFloors, RecoveryError>;
}

/// Point-lookup result against the durable recovery journal commit digest index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecoveryJournalDigestLookup {
    /// Indexed journal sequence matching the queried coverage digest, if any.
    pub matched_sequence: Option<u64>,
    /// Lowest journal sequence currently indexed for this scope, if any.
    pub lowest_indexed_sequence: Option<u64>,
}

/// Durable local persistence surface for recovery artifacts and quarantine state.
/// The checked state remains quarantined; this trait has no traffic-enable method.
pub trait RecoveryStore {
    /// Reads this scope's durable journal head.
    fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure>;
    /// Appends one contiguous record after independent replication and read-back.
    fn append_recovery_journal(
        &mut self,
        entry: &SealedJournalEntry,
        receipt: &CustodyReceipt,
    ) -> Result<RecoveryJournalHead, StorageFailure>;
    /// Appends one contiguous record and durably indexes its commit coverage
    /// digest in the same atomic transaction.
    fn append_recovery_journal_with_digest(
        &mut self,
        entry: &SealedJournalEntry,
        receipt: &CustodyReceipt,
        coverage_digest: &[u8; 48],
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        let _ = coverage_digest;
        self.append_recovery_journal(entry, receipt)
    }
    /// Looks up a commit coverage digest in this scope's durable digest index,
    /// returning any matched sequence together with the lowest indexed sequence.
    fn lookup_recovery_journal_digest(
        &mut self,
        coverage_digest: &[u8; 48],
    ) -> Result<RecoveryJournalDigestLookup, StorageFailure> {
        let _ = coverage_digest;
        Ok(RecoveryJournalDigestLookup::default())
    }
    /// Backfills `(coverage_digest, sequence)` mappings discovered while
    /// scanning pre-existing unindexed legacy journal entries.
    fn record_recovery_journal_digests(
        &mut self,
        entries: &[([u8; 48], u64)],
    ) -> Result<(), StorageFailure> {
        let _ = entries;
        Ok(())
    }
    /// Stores an encrypted snapshot whose sequence and hash match the local journal head.
    fn store_recovery_snapshot(
        &mut self,
        snapshot: &SealedSnapshot,
        receipt: &CustodyReceipt,
    ) -> Result<[u8; 48], StorageFailure>;
    /// Fresh-connection read-back of a snapshot with local digests checked.
    fn load_recovery_snapshot(
        &mut self,
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, StorageFailure>;
    /// Fresh-connection read-back of a bounded journal range, rejecting gaps.
    fn read_recovery_journal(
        &mut self,
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, StorageFailure>;
    /// Persists exactly the next externally wrapped key version for this scope.
    fn record_recovery_key_rotation(
        &mut self,
        key: &WrappedRecoveryKey,
    ) -> Result<(), StorageFailure>;
    /// Creates a quarantine job and advances this scope's writer fence.
    fn begin_quarantine_restore(
        &mut self,
        restore_id: &[u8],
        snapshot_id: &[u8; 48],
    ) -> Result<u64, StorageFailure>;
    /// Marks a validated result as checked while retaining quarantine.
    fn mark_quarantine_restore_checked(
        &mut self,
        ready: &ReadyRestore,
    ) -> Result<(), StorageFailure>;
}

/// Restore evidence constructible only after all recovery checks pass.
#[derive(Debug)]
pub struct ReadyRestore {
    restore_id: Vec<u8>,
    snapshot_id: [u8; 48],
    sequence: u64,
    fence: u64,
    key_version: u64,
    evidence_digest: [u8; 48],
}

impl ReadyRestore {
    /// Returns the quarantine restore operation identifier.
    pub fn restore_id(&self) -> &[u8] {
        &self.restore_id
    }

    /// Returns the validated snapshot manifest identifier.
    pub const fn snapshot_id(&self) -> &[u8; 48] {
        &self.snapshot_id
    }

    /// Returns the validated end journal sequence.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the fresh writer fence allocated to this recovery generation.
    pub const fn fence(&self) -> u64 {
        self.fence
    }

    /// Returns the newest key version required by recovered bytes.
    pub const fn key_version(&self) -> u64 {
        self.key_version
    }

    /// Returns the validated restore evidence digest.
    pub const fn evidence_digest(&self) -> &[u8; 48] {
        &self.evidence_digest
    }
}

/// Non-secret receipt for a restore that passed checks and remains quarantined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineRestoreReceipt {
    /// Restore operation identifier.
    pub restore_id: Vec<u8>,
    /// Snapshot manifest identifier.
    pub snapshot_id: [u8; 48],
    /// Last committed journal sequence recovered.
    pub sequence: u64,
    /// Fresh writer fence allocated to this recovery generation.
    pub fence: u64,
    /// Newest scoped key version needed by the recovered bytes.
    pub key_version: u64,
    /// Digest binding the validated inputs and reconciliation evidence.
    pub evidence_digest: [u8; 48],
    /// Number of acknowledged subjects compared by the reconciler.
    pub acknowledged_subjects: u64,
    /// Number of pending intents discovered in committed state.
    pub pending_intents: u64,
    /// Number of pending intents reconciled without reissue.
    pub reconciled_pending: u64,
}

/// Evidence returned by the service-specific pending-work reconciler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconciliationEvidence {
    /// Number of acknowledged subjects compared exactly.
    pub acknowledged_subjects: u64,
    /// Number of pending intents discovered.
    pub pending_intents: u64,
    /// Number of pending intents reconciled to authoritative results.
    pub reconciled_pending: u64,
    /// Digest of the rebuilt committed state after replay.
    pub state_digest: [u8; 48],
}

/// Authorization boundary for recovery operators. Any uncertainty must return false.
pub trait RestoreAccessControl {
    /// Returns true only when this exact scope and restore operation are currently authorized.
    fn restore_allowed(&self, scope: &[u8; 48], restore_id: &[u8]) -> bool;
}

/// Service-specific reducer that rebuilds state and resolves pending intents without reissue.
pub trait PendingWorkReconciler {
    /// Replays committed snapshot and journal plaintext in quarantine.
    fn reconcile_pending_work(
        &mut self,
        scope: &[u8; 48],
        snapshot_state: &[u8],
        journal_records: &[Vec<u8>],
    ) -> Result<ReconciliationEvidence, RecoveryError>;
}

/// Recovery protocol validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    /// A bounded or canonical input was malformed.
    Malformed(&'static str),
    /// A record does not bind the exact requested hosted scope.
    ScopeMismatch,
    /// A manifest or ciphertext digest is corrupt.
    CorruptManifest,
    /// A custody signature is missing or invalid.
    InvalidSignature,
    /// Restore access is missing, expired, or revoked.
    AccessRevoked,
    /// A scoped key is missing, revoked, or retired.
    KeyUnavailable,
    /// A sequence is missing from the requested contiguous range.
    JournalGap {
        /// Sequence required by the contiguous chain.
        expected: u64,
        /// Sequence actually present.
        actual: u64,
    },
    /// A hash or byte conflict exists at one journal sequence.
    JournalConflict {
        /// Sequence at which the conflict was detected.
        sequence: u64,
    },
    /// One safety floor is not covered.
    SafetyFloorNotCovered(&'static str),
    /// A restore check refused readiness.
    RestoreCheckFailed(&'static str),
    /// Separate custody is unavailable or did not reread exact bytes.
    CustodyUnavailable,
    /// Durable recovery storage failed or contradicted its read-back.
    StorageFailed,
    /// A delegated crypto, signature, or replay provider failed closed.
    ProviderUnavailable,
}

impl RecoveryError {
    /// Stable machine-readable recovery error code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed(_) => "ERR_RECOVERY_MALFORMED",
            Self::ScopeMismatch => "ERR_RECOVERY_SCOPE",
            Self::CorruptManifest => "ERR_RECOVERY_MANIFEST",
            Self::InvalidSignature => "ERR_RECOVERY_SIGNATURE",
            Self::AccessRevoked => "ERR_RECOVERY_ACCESS_REVOKED",
            Self::KeyUnavailable => "ERR_RECOVERY_KEY_UNAVAILABLE",
            Self::JournalGap { .. } => "ERR_RECOVERY_JOURNAL_GAP",
            Self::JournalConflict { .. } => "ERR_RECOVERY_JOURNAL_CONFLICT",
            Self::SafetyFloorNotCovered(_) => "ERR_RECOVERY_FLOOR_NOT_COVERED",
            Self::RestoreCheckFailed(_) => "ERR_RECOVERY_CHECK_FAILED",
            Self::CustodyUnavailable => "ERR_RECOVERY_CUSTODY_UNAVAILABLE",
            Self::StorageFailed => "ERR_RECOVERY_STORAGE",
            Self::ProviderUnavailable => "ERR_RECOVERY_PROVIDER_UNAVAILABLE",
        }
    }
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(field)
            | Self::SafetyFloorNotCovered(field)
            | Self::RestoreCheckFailed(field) => write!(f, "{}: {field}", self.code()),
            Self::JournalGap { expected, actual } => {
                write!(f, "{}: expected {expected}, found {actual}", self.code())
            }
            Self::JournalConflict { sequence } => {
                write!(f, "{} at sequence {sequence}", self.code())
            }
            _ => f.write_str(self.code()),
        }
    }
}
impl Error for RecoveryError {}

/// Deterministic genesis hash for a scope with no journal entries.
pub fn recovery_genesis(scope: &[u8; 48]) -> [u8; 48] {
    let mut bytes = HEAD_TAG.to_vec();
    bytes.extend_from_slice(scope);
    sha384(&bytes)
}

/// Opens and verifies a complete journal suffix from a snapshot to a known head.
pub fn open_journal_range<K: RecoveryKeyCustody + ?Sized>(
    scope: &[u8; 48],
    start_sequence: u64,
    start_hash: [u8; 48],
    entries: &[SealedJournalEntry],
    expected_end: RecoveryJournalHead,
    keys: &K,
) -> Result<(Vec<Vec<u8>>, SafetyFloors), RecoveryError> {
    let count =
        u64::try_from(entries.len()).map_err(|_| RecoveryError::Malformed("journal count"))?;
    let end = start_sequence
        .checked_add(count)
        .ok_or(RecoveryError::Malformed("journal sequence overflow"))?;
    if entries.len() > MAX_RECOVERY_JOURNAL_ENTRIES || end != expected_end.sequence {
        return Err(RecoveryError::JournalGap {
            expected: expected_end.sequence,
            actual: end,
        });
    }
    let mut previous = start_hash;
    let mut clear_records = Vec::with_capacity(entries.len());
    let mut floors = None;
    for (index, entry) in entries.iter().enumerate() {
        let offset =
            u64::try_from(index).map_err(|_| RecoveryError::Malformed("journal sequence"))?;
        let expected = start_sequence
            .checked_add(offset)
            .and_then(|n| n.checked_add(1))
            .ok_or(RecoveryError::Malformed("journal sequence overflow"))?;
        if entry.sequence != expected {
            return Err(RecoveryError::JournalGap {
                expected,
                actual: entry.sequence,
            });
        }
        if entry.previous_hash != previous {
            return Err(RecoveryError::JournalConflict { sequence: expected });
        }
        clear_records.push(entry.open(scope, keys)?);
        previous = entry.entry_hash;
        floors = Some(entry.floors);
    }
    if previous != expected_end.hash {
        return Err(RecoveryError::JournalConflict {
            sequence: expected_end.sequence,
        });
    }
    Ok((clear_records, floors.unwrap_or(SafetyFloors::zero())))
}

/// Compares every recovered mark with independently authenticated minimums.
pub fn compare_safety_floors(
    recovered: SafetyFloors,
    required: AuthenticatedSafetyFloors,
) -> Result<(), RecoveryError> {
    let min = required.floors;
    if !covers(recovered.policy, min.policy) {
        return Err(RecoveryError::SafetyFloorNotCovered("policy"));
    }
    if !covers(recovered.roster, min.roster) {
        return Err(RecoveryError::SafetyFloorNotCovered("roster"));
    }
    if !covers(recovered.publication, min.publication) {
        return Err(RecoveryError::SafetyFloorNotCovered("publication"));
    }
    if !covers(recovered.writer_fence, min.writer_fence) {
        return Err(RecoveryError::SafetyFloorNotCovered("writer-fence"));
    }
    if !covers(recovered.deletion, min.deletion) {
        return Err(RecoveryError::SafetyFloorNotCovered("deletion"));
    }
    if !covers(recovered.revocation, min.revocation) {
        return Err(RecoveryError::SafetyFloorNotCovered("revocation"));
    }
    if !covers(recovered.cancellation, min.cancellation) {
        return Err(RecoveryError::SafetyFloorNotCovered("cancellation"));
    }
    Ok(())
}

/// Replicates and rereads an encrypted snapshot before persisting its local copy.
pub fn replicate_snapshot_before_ack<
    S: RecoveryStore + ?Sized,
    C: IndependentRecoveryCustodian + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    snapshot: &SealedSnapshot,
) -> Result<[u8; 48], StorageFailure> {
    let receipt = custodian
        .store_snapshot(snapshot)
        .map_err(|_| crate::UNAVAILABLE)?;
    let remote = custodian
        .read_snapshot(&snapshot.manifest.scope, &snapshot.manifest.id())
        .map_err(|_| crate::UNAVAILABLE)?
        .ok_or(crate::UNAVAILABLE)?;
    if remote != *snapshot {
        return Err(StorageFailure::Corrupted);
    }
    store.store_recovery_snapshot(snapshot, &receipt)
}

/// Replicates and rereads a committed journal record before the caller acknowledges it.
pub fn replicate_journal_before_ack<
    S: RecoveryStore + ?Sized,
    C: IndependentRecoveryCustodian + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    entry: &SealedJournalEntry,
) -> Result<RecoveryJournalHead, StorageFailure> {
    let receipt = custodian
        .store_journal_entry(entry)
        .map_err(|_| crate::UNAVAILABLE)?;
    let remote = custodian
        .read_journal(&entry.scope, entry.sequence, entry.sequence)
        .map_err(|_| crate::UNAVAILABLE)?;
    if remote.as_slice() != std::slice::from_ref(entry) {
        return Err(StorageFailure::Corrupted);
    }
    store.append_recovery_journal(entry, &receipt)
}

/// Rotates a scoped data key by controlled external rewrap and records the exact next version.
pub fn rotate_scoped_key<S: RecoveryStore + ?Sized, K: RecoveryKeyCustody + ?Sized>(
    store: &mut S,
    keys: &K,
    scope: &[u8; 48],
) -> Result<WrappedRecoveryKey, RecoveryError> {
    let active = keys.active_key_version(scope)?;
    if active == 0 || !keys.key_available(scope, active) {
        return Err(RecoveryError::KeyUnavailable);
    }
    let next = active
        .checked_add(1)
        .ok_or(RecoveryError::Malformed("key version overflow"))?;
    let wrapped = keys.rotate_key(scope, active, next)?;
    validate_wrapped_key(scope, &wrapped)?;
    store
        .record_recovery_key_rotation(&wrapped)
        .map_err(|_| RecoveryError::StorageFailed)?;
    Ok(wrapped)
}

/// Validates, fences, replays, reconciles, and marks one restore checked while retaining quarantine.
/// This function deliberately has no traffic-routing effect.
#[allow(clippy::too_many_arguments)]
pub fn quarantine_restore<
    S: RecoveryStore + ?Sized,
    K: RecoveryKeyCustody + ?Sized,
    M: RecoveryManifestAuthenticator + ?Sized,
    C: IndependentRecoveryCustodian + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
    A: RestoreAccessControl + ?Sized,
    R: PendingWorkReconciler + ?Sized,
>(
    scope: &[u8; 48],
    restore_id: &[u8],
    snapshot_id: &[u8; 48],
    store: &mut S,
    keys: &K,
    manifest_auth: &M,
    custodian: &C,
    floor_auth: &F,
    access: &A,
    reconciler: &mut R,
) -> Result<QuarantineRestoreReceipt, RecoveryError> {
    check_restore_id(restore_id)?;
    if !access.restore_allowed(scope, restore_id) {
        return Err(RecoveryError::AccessRevoked);
    }
    let fence = store
        .begin_quarantine_restore(restore_id, snapshot_id)
        .map_err(|_| RecoveryError::StorageFailed)?;

    let local = store
        .load_recovery_snapshot(snapshot_id)
        .map_err(|_| RecoveryError::StorageFailed)?
        .ok_or(RecoveryError::RestoreCheckFailed("snapshot-missing"))?;
    if &local.manifest.scope != scope {
        return Err(RecoveryError::ScopeMismatch);
    }
    if local.manifest.id() != *snapshot_id {
        return Err(RecoveryError::CorruptManifest);
    }
    let independent = custodian
        .read_snapshot(scope, snapshot_id)?
        .ok_or(RecoveryError::CustodyUnavailable)?;
    if independent != local {
        return Err(RecoveryError::CorruptManifest);
    }
    let snapshot_plaintext = local.open(scope, keys, manifest_auth)?;

    let local_head = store
        .recovery_journal_head()
        .map_err(|_| RecoveryError::StorageFailed)?;
    let independent_head = custodian.journal_head(scope)?;
    if local_head != independent_head {
        return Err(RecoveryError::JournalConflict {
            sequence: local_head.sequence.max(independent_head.sequence),
        });
    }
    if local_head.sequence < local.manifest.sequence {
        return Err(RecoveryError::JournalGap {
            expected: local.manifest.sequence,
            actual: local_head.sequence,
        });
    }

    let entries = if local_head.sequence == local.manifest.sequence {
        Vec::new()
    } else {
        let first = local
            .manifest
            .sequence
            .checked_add(1)
            .ok_or(RecoveryError::Malformed("journal sequence overflow"))?;
        let local_entries = store
            .read_recovery_journal(first, local_head.sequence)
            .map_err(|_| RecoveryError::StorageFailed)?;
        let independent_entries = custodian.read_journal(scope, first, local_head.sequence)?;
        if independent_entries != local_entries {
            return Err(RecoveryError::JournalConflict {
                sequence: local_head.sequence,
            });
        }
        local_entries
    };
    let (journal_plaintexts, _) = open_journal_range(
        scope,
        local.manifest.sequence,
        local.manifest.journal_head,
        &entries,
        local_head,
        keys,
    )?;

    let mut recovered_floors = local.manifest.floors;
    let mut newest_key_version = local.manifest.key_version;
    for entry in &entries {
        if entry.key_version < newest_key_version {
            return Err(RecoveryError::RestoreCheckFailed("key-version-regression"));
        }
        if !entry.floors.covers(recovered_floors) {
            return Err(RecoveryError::RestoreCheckFailed("safety-floor-regression"));
        }
        newest_key_version = entry.key_version;
        recovered_floors = entry.floors;
    }

    let signed = custodian.safety_floors(scope)?;
    let required = AuthenticatedSafetyFloors::verify(&signed, *scope, floor_auth)?;
    compare_safety_floors(recovered_floors, required)?;

    if !access.restore_allowed(scope, restore_id) {
        return Err(RecoveryError::AccessRevoked);
    }
    let reconciliation =
        reconciler.reconcile_pending_work(scope, &snapshot_plaintext, &journal_plaintexts)?;
    if reconciliation.reconciled_pending > reconciliation.pending_intents {
        return Err(RecoveryError::RestoreCheckFailed("pending-reconciliation"));
    }
    let evidence_digest = restore_evidence_digest(
        scope,
        restore_id,
        snapshot_id,
        local_head.sequence,
        fence,
        newest_key_version,
        recovered_floors,
        reconciliation,
    );
    let ready = ReadyRestore {
        restore_id: restore_id.to_vec(),
        snapshot_id: *snapshot_id,
        sequence: local_head.sequence,
        fence,
        key_version: newest_key_version,
        evidence_digest,
    };
    store
        .mark_quarantine_restore_checked(&ready)
        .map_err(|_| RecoveryError::StorageFailed)?;
    Ok(QuarantineRestoreReceipt {
        restore_id: restore_id.to_vec(),
        snapshot_id: *snapshot_id,
        sequence: local_head.sequence,
        fence,
        key_version: newest_key_version,
        evidence_digest,
        acknowledged_subjects: reconciliation.acknowledged_subjects,
        pending_intents: reconciliation.pending_intents,
        reconciled_pending: reconciliation.reconciled_pending,
    })
}

fn validate_wrapped_key(scope: &[u8; 48], key: &WrappedRecoveryKey) -> Result<(), RecoveryError> {
    if &key.scope != scope {
        return Err(RecoveryError::ScopeMismatch);
    }
    if key.version == 0 || key.previous_version.checked_add(1) != Some(key.version) {
        return Err(RecoveryError::Malformed("key rotation version"));
    }
    if key.wrapped_key.is_empty()
        || key.wrapped_key.len() > MAX_RECOVERY_BYTES
        || key.custody_receipt.is_empty()
        || key.custody_receipt.len() > SIGNATURE_LIMIT
    {
        return Err(RecoveryError::Malformed("wrapped key"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn restore_evidence_digest(
    scope: &[u8; 48],
    restore_id: &[u8],
    snapshot_id: &[u8; 48],
    sequence: u64,
    fence: u64,
    key_version: u64,
    floors: SafetyFloors,
    reconciliation: ReconciliationEvidence,
) -> [u8; 48] {
    let mut bytes = EVIDENCE_TAG.to_vec();
    bytes.extend_from_slice(scope);
    bytes.extend_from_slice(&(restore_id.len() as u64).to_be_bytes());
    bytes.extend_from_slice(restore_id);
    bytes.extend_from_slice(snapshot_id);
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&fence.to_be_bytes());
    bytes.extend_from_slice(&key_version.to_be_bytes());
    floors.encode(&mut bytes);
    bytes.extend_from_slice(&reconciliation.acknowledged_subjects.to_be_bytes());
    bytes.extend_from_slice(&reconciliation.pending_intents.to_be_bytes());
    bytes.extend_from_slice(&reconciliation.reconciled_pending.to_be_bytes());
    bytes.extend_from_slice(&reconciliation.state_digest);
    sha384(&bytes)
}

fn check_restore_id(bytes: &[u8]) -> Result<(), RecoveryError> {
    if bytes.is_empty() || bytes.len() > MAX_ID_BYTES {
        Err(RecoveryError::Malformed("restore id"))
    } else {
        Ok(())
    }
}

fn check_bytes(bytes: &[u8]) -> Result<(), RecoveryError> {
    if bytes.is_empty() || bytes.len() > MAX_RECOVERY_BYTES {
        Err(RecoveryError::Malformed("recovery payload size"))
    } else {
        Ok(())
    }
}

fn snapshot_aad(scope: &[u8; 48], sequence: u64, key_version: u64) -> Vec<u8> {
    let mut out = SNAPSHOT_AAD_TAG.to_vec();
    out.extend_from_slice(scope);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&key_version.to_be_bytes());
    out
}

fn journal_aad(
    scope: &[u8; 48],
    sequence: u64,
    key_version: u64,
    previous_hash: &[u8; 48],
    floors: SafetyFloors,
) -> Vec<u8> {
    let mut out = JOURNAL_AAD_TAG.to_vec();
    out.extend_from_slice(scope);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&key_version.to_be_bytes());
    out.extend_from_slice(previous_hash);
    floors.encode(&mut out);
    out
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], RecoveryError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or(RecoveryError::Malformed("record length"))?;
        let result = self
            .bytes
            .get(self.offset..end)
            .ok_or(RecoveryError::Malformed("record length"))?;
        self.offset = end;
        Ok(result)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], RecoveryError> {
        self.take(N)?
            .try_into()
            .map_err(|_| RecoveryError::Malformed("record field"))
    }

    fn u64(&mut self) -> Result<u64, RecoveryError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn floor(&mut self) -> Result<SafetyFloor, RecoveryError> {
        Ok(SafetyFloor {
            revision: self.u64()?,
            digest: self.array()?,
        })
    }

    fn done(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

#[cfg(feature = "postgres")]
fn validate_entry(scope: &[u8; 48], entry: &SealedJournalEntry) -> Result<(), StorageFailure> {
    if &entry.scope != scope {
        return Err(StorageFailure::PermissionDenied);
    }
    if entry.sequence == 0
        || entry.key_version == 0
        || entry.ciphertext.is_empty()
        || entry.ciphertext.len() > MAX_RECOVERY_BYTES
        || entry.canonical_bytes().len() > MAX_STORED_JOURNAL_ENTRY_BYTES
    {
        return Err(StorageFailure::BoundsExceeded);
    }
    if sha384(&entry.canonical_bytes()) != entry.entry_hash {
        return Err(CORRUPT);
    }
    i64_exact(entry.sequence)?;
    i64_exact(entry.key_version)?;
    Ok(())
}

#[cfg(feature = "postgres")]
fn validate_snapshot(scope: &[u8; 48], snapshot: &SealedSnapshot) -> Result<(), StorageFailure> {
    if &snapshot.manifest.scope != scope {
        return Err(StorageFailure::PermissionDenied);
    }
    if snapshot.manifest.schema_version != 1
        || snapshot.manifest.key_version == 0
        || snapshot.ciphertext.is_empty()
        || snapshot.ciphertext.len() > MAX_RECOVERY_BYTES
        || usize::try_from(snapshot.manifest.ciphertext_len).ok() != Some(snapshot.ciphertext.len())
        || sha384(&snapshot.ciphertext) != snapshot.manifest.ciphertext_digest
        || snapshot.signature.is_empty()
        || snapshot.signature.len() > SIGNATURE_LIMIT
    {
        return Err(StorageFailure::BoundsExceeded);
    }
    i64_exact(snapshot.manifest.sequence)?;
    i64_exact(snapshot.manifest.key_version)?;
    Ok(())
}

#[cfg(feature = "postgres")]
fn validate_receipt(receipt: &CustodyReceipt) -> Result<(), StorageFailure> {
    if receipt.as_bytes().is_empty() || receipt.as_bytes().len() > SIGNATURE_LIMIT {
        Err(StorageFailure::BoundsExceeded)
    } else {
        Ok(())
    }
}

#[cfg(feature = "postgres")]
fn i64_exact(value: u64) -> Result<i64, StorageFailure> {
    i64::try_from(value).map_err(|_| StorageFailure::BoundsExceeded)
}

#[cfg(feature = "postgres")]
fn u64_exact(value: i64) -> Result<u64, StorageFailure> {
    u64::try_from(value).map_err(|_| CORRUPT)
}

#[cfg(feature = "postgres")]
fn array48(bytes: &[u8]) -> Result<[u8; 48], StorageFailure> {
    bytes.try_into().map_err(|_| CORRUPT)
}

#[cfg(feature = "postgres")]
fn lock_scope(tx: &mut DurableTx<'_>, scope: &[u8; 48]) -> Result<(), StorageFailure> {
    let lock = i64::from_be_bytes(scope[..8].try_into().map_err(|_| CORRUPT)?);
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&lock])?;
    Ok(())
}

#[cfg(feature = "postgres")]
fn insert_genesis_head(tx: &mut DurableTx<'_>, scope: &[u8; 48]) -> Result<(), StorageFailure> {
    let hash = recovery_genesis(scope).to_vec();
    tx.execute(
        "INSERT INTO pqvcs_hosted_store.recovery_heads(scope_key,sequence,hash,writer_fence) VALUES($1,0,$2,0) ON CONFLICT(scope_key) DO NOTHING",
        &[&&scope[..], &hash],
    )?;
    Ok(())
}

#[cfg(feature = "postgres")]
fn read_head_tx(
    tx: &mut DurableTx<'_>,
    scope: &[u8; 48],
) -> Result<(RecoveryJournalHead, u64), StorageFailure> {
    let row = tx.query_opt(
        "SELECT sequence,hash,writer_fence FROM pqvcs_hosted_store.recovery_heads WHERE scope_key=$1 FOR UPDATE",
        &[&&scope[..]],
    )?;
    let Some(row) = row else {
        return Ok((
            RecoveryJournalHead {
                sequence: 0,
                hash: recovery_genesis(scope),
            },
            0,
        ));
    };
    let sequence = u64_exact(row.get::<_, i64>(0))?;
    let hash = array48(&row.get::<_, Vec<u8>>(1))?;
    let writer_fence = u64_exact(row.get::<_, i64>(2))?;
    Ok((RecoveryJournalHead { sequence, hash }, writer_fence))
}

#[cfg(feature = "postgres")]
fn ensure_head_tx(
    tx: &mut DurableTx<'_>,
    scope: &[u8; 48],
) -> Result<(RecoveryJournalHead, u64), StorageFailure> {
    insert_genesis_head(tx, scope)?;
    read_head_tx(tx, scope)
}

#[cfg(feature = "postgres")]
fn entry_from_bytes(bytes: &[u8]) -> Result<SealedJournalEntry, StorageFailure> {
    let entry = SealedJournalEntry::decode(bytes).map_err(|_| CORRUPT)?;
    if entry.canonical_bytes() != bytes || sha384(bytes) != entry.entry_hash {
        return Err(CORRUPT);
    }
    Ok(entry)
}

#[cfg(feature = "postgres")]
fn snapshot_from_row(
    scope: &[u8; 48],
    snapshot_id: &[u8; 48],
    manifest_bytes: Vec<u8>,
    signature: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<SealedSnapshot, StorageFailure> {
    let manifest = SnapshotManifest::decode(&manifest_bytes).map_err(|_| CORRUPT)?;
    if manifest.canonical_bytes() != manifest_bytes || &manifest.id() != snapshot_id {
        return Err(CORRUPT);
    }
    let snapshot = SealedSnapshot {
        manifest,
        signature,
        ciphertext,
    };
    validate_snapshot(scope, &snapshot)?;
    Ok(snapshot)
}

#[cfg(feature = "postgres")]
fn key_matches(
    key: &WrappedRecoveryKey,
    previous: i64,
    wrapped: &[u8],
    receipt: &[u8],
) -> Result<bool, StorageFailure> {
    Ok(u64_exact(previous)? == key.previous_version
        && wrapped == key.wrapped_key
        && receipt == key.custody_receipt)
}

#[cfg(feature = "postgres")]
fn read_recovery_head_on(
    client: &mut PooledClient,
    scope: &[u8; 48],
) -> Result<RecoveryJournalHead, StorageFailure> {
    let row = client.query_opt(
        "SELECT sequence,hash FROM pqvcs_hosted_store.recovery_heads WHERE scope_key=$1",
        &[&&scope[..]],
    )?;
    let Some(row) = row else {
        return Ok(RecoveryJournalHead {
            sequence: 0,
            hash: recovery_genesis(scope),
        });
    };
    Ok(RecoveryJournalHead {
        sequence: u64_exact(row.get::<_, i64>(0))?,
        hash: array48(&row.get::<_, Vec<u8>>(1))?,
    })
}

#[cfg(feature = "postgres")]
fn read_recovery_journal_on(
    client: &mut PooledClient,
    scope: &[u8; 48],
    first: u64,
    last: u64,
) -> Result<Vec<SealedJournalEntry>, StorageFailure> {
    if first == 0 || last < first {
        return Err(StorageFailure::BoundsExceeded);
    }
    let count = last - first + 1;
    if count > MAX_RECOVERY_JOURNAL_ENTRIES as u64 {
        return Err(StorageFailure::BoundsExceeded);
    }
    let first_i64 = i64_exact(first)?;
    let last_i64 = i64_exact(last)?;
    let rows = client.query(
        "SELECT sequence,entry FROM pqvcs_hosted_store.recovery_journal WHERE scope_key=$1 AND sequence>=$2 AND sequence<=$3 ORDER BY sequence",
        &[&&scope[..], &first_i64, &last_i64],
    )?;
    if rows.len() != usize::try_from(count).map_err(|_| StorageFailure::BoundsExceeded)? {
        return Err(CORRUPT);
    }
    let mut entries = Vec::with_capacity(rows.len());
    for (index, row) in rows.into_iter().enumerate() {
        let expected = first + index as u64;
        if u64_exact(row.get::<_, i64>(0))? != expected {
            return Err(CORRUPT);
        }
        let entry = entry_from_bytes(&row.get::<_, Vec<u8>>(1))?;
        validate_entry(scope, &entry)?;
        if entry.sequence != expected {
            return Err(CORRUPT);
        }
        entries.push(entry);
    }
    Ok(entries)
}

#[cfg(feature = "postgres")]
impl PgHostedStore {
    fn append_recovery_journal_inner(
        &mut self,
        entry: &SealedJournalEntry,
        receipt: &CustodyReceipt,
        coverage_digest: Option<&[u8; 48]>,
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        validate_entry(&self.scope_key, entry)?;
        validate_receipt(receipt)?;
        let entry_bytes = entry.canonical_bytes();
        let receipt_bytes = receipt.as_bytes().to_vec();
        let sequence_i64 = i64_exact(entry.sequence)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let (head, _) = ensure_head_tx(&mut tx, &self.scope_key)?;
        if entry.sequence <= head.sequence {
            let row = tx.query_opt(
                "SELECT entry FROM pqvcs_hosted_store.recovery_journal WHERE scope_key=$1 AND sequence=$2",
                &[&&self.scope_key[..], &sequence_i64],
            )?;
            let exact = row
                .map(|row| entry_from_bytes(&row.get::<_, Vec<u8>>(0)))
                .transpose()?
                .as_ref()
                == Some(entry);
            if entry.sequence == head.sequence && exact {
                if let Some(digest) = coverage_digest {
                    tx.execute(
                        "INSERT INTO pqvcs_hosted_store.recovery_journal_digests(scope_key,coverage_digest,sequence) \
                         VALUES($1,$2,$3) ON CONFLICT(scope_key,coverage_digest) DO NOTHING",
                        &[&&self.scope_key[..], &&digest[..], &sequence_i64],
                    )?;
                }
                tx.commit()?;
                return Ok(head);
            }
            return Err(StorageFailure::AlreadyExists);
        }
        if entry.sequence != head.sequence + 1 {
            return Err(StorageFailure::GenerationMismatch {
                expected: head.sequence + 1,
                actual: entry.sequence,
            });
        }
        if entry.previous_hash != head.hash {
            return Err(CORRUPT);
        }
        tx.execute(
            "INSERT INTO pqvcs_hosted_store.recovery_journal(scope_key,sequence,entry_hash,entry,custody_receipt) VALUES($1,$2,$3,$4,$5)",
            &[&&self.scope_key[..], &sequence_i64, &&entry.entry_hash[..], &entry_bytes, &receipt_bytes],
        )?;
        let changed = tx.execute(
            "UPDATE pqvcs_hosted_store.recovery_heads SET sequence=$2,hash=$3 WHERE scope_key=$1",
            &[&&self.scope_key[..], &sequence_i64, &&entry.entry_hash[..]],
        )?;
        if changed != 1 {
            return Err(CORRUPT);
        }
        if let Some(digest) = coverage_digest {
            tx.execute(
                "INSERT INTO pqvcs_hosted_store.recovery_journal_digests(scope_key,coverage_digest,sequence) \
                 VALUES($1,$2,$3) ON CONFLICT(scope_key,coverage_digest) DO NOTHING",
                &[&&self.scope_key[..], &&digest[..], &sequence_i64],
            )?;
        }
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let stored =
            read_recovery_journal_on(&mut fresh, &self.scope_key, entry.sequence, entry.sequence)?;
        let new_head = read_recovery_head_on(&mut fresh, &self.scope_key)?;
        if stored.as_slice() != std::slice::from_ref(entry)
            || new_head.sequence != entry.sequence
            || new_head.hash != entry.entry_hash
        {
            return Err(CORRUPT);
        }
        Ok(new_head)
    }
}

#[cfg(feature = "postgres")]
impl RecoveryStore for PgHostedStore {
    fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure> {
        let mut fresh = self.checkout()?;
        read_recovery_head_on(&mut fresh, &self.scope_key)
    }

    fn append_recovery_journal(
        &mut self,
        entry: &SealedJournalEntry,
        receipt: &CustodyReceipt,
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        self.append_recovery_journal_inner(entry, receipt, None)
    }

    fn append_recovery_journal_with_digest(
        &mut self,
        entry: &SealedJournalEntry,
        receipt: &CustodyReceipt,
        coverage_digest: &[u8; 48],
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        self.append_recovery_journal_inner(entry, receipt, Some(coverage_digest))
    }

    fn lookup_recovery_journal_digest(
        &mut self,
        coverage_digest: &[u8; 48],
    ) -> Result<RecoveryJournalDigestLookup, StorageFailure> {
        let mut fresh = self.checkout()?;
        let row = fresh.query_one(
            "SELECT \
             (SELECT sequence FROM pqvcs_hosted_store.recovery_journal_digests WHERE scope_key=$1 AND coverage_digest=$2), \
             (SELECT MIN(sequence) FROM pqvcs_hosted_store.recovery_journal_digests WHERE scope_key=$1)",
            &[&&self.scope_key[..], &&coverage_digest[..]],
        )?;
        let matched_sequence = row.get::<_, Option<i64>>(0).map(u64_exact).transpose()?;
        let lowest_indexed_sequence = row.get::<_, Option<i64>>(1).map(u64_exact).transpose()?;
        if matched_sequence == Some(0) || lowest_indexed_sequence == Some(0) {
            return Err(CORRUPT);
        }
        Ok(RecoveryJournalDigestLookup {
            matched_sequence,
            lowest_indexed_sequence,
        })
    }

    fn record_recovery_journal_digests(
        &mut self,
        entries: &[([u8; 48], u64)],
    ) -> Result<(), StorageFailure> {
        if entries.is_empty() {
            return Ok(());
        }
        if entries.len() > MAX_RECOVERY_JOURNAL_ENTRIES {
            return Err(StorageFailure::BoundsExceeded);
        }
        let mut digests = Vec::with_capacity(entries.len());
        let mut sequences = Vec::with_capacity(entries.len());
        for (digest, sequence) in entries {
            if *sequence == 0 {
                return Err(StorageFailure::BoundsExceeded);
            }
            digests.push(digest.as_slice());
            sequences.push(i64_exact(*sequence)?);
        }
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        tx.execute(
            "INSERT INTO pqvcs_hosted_store.recovery_journal_digests(scope_key,coverage_digest,sequence) \
             SELECT $1,u.coverage_digest,u.sequence \
             FROM unnest($2::bytea[],$3::bigint[]) AS u(coverage_digest,sequence) \
             ON CONFLICT(scope_key,coverage_digest) DO NOTHING",
            &[&&self.scope_key[..], &digests, &sequences],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn store_recovery_snapshot(
        &mut self,
        snapshot: &SealedSnapshot,
        receipt: &CustodyReceipt,
    ) -> Result<[u8; 48], StorageFailure> {
        validate_snapshot(&self.scope_key, snapshot)?;
        validate_receipt(receipt)?;
        let id = snapshot.manifest.id();
        let manifest_bytes = snapshot.manifest.canonical_bytes();
        let receipt_bytes = receipt.as_bytes().to_vec();
        let sequence_i64 = i64_exact(snapshot.manifest.sequence)?;
        let key_version_i64 = i64_exact(snapshot.manifest.key_version)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let existing = tx.query_opt(
            "SELECT manifest,signature,ciphertext FROM pqvcs_hosted_store.recovery_snapshots WHERE scope_key=$1 AND snapshot_id=$2",
            &[&&self.scope_key[..], &&id[..]],
        )?;
        if let Some(row) = existing {
            let stored =
                snapshot_from_row(&self.scope_key, &id, row.get(0), row.get(1), row.get(2))?;
            if stored == *snapshot {
                tx.commit()?;
                return Ok(id);
            }
            return Err(StorageFailure::AlreadyExists);
        }
        let (head, _) = ensure_head_tx(&mut tx, &self.scope_key)?;
        if head.sequence != snapshot.manifest.sequence {
            return Err(StorageFailure::GenerationMismatch {
                expected: head.sequence,
                actual: snapshot.manifest.sequence,
            });
        }
        if head.hash != snapshot.manifest.journal_head {
            return Err(CORRUPT);
        }
        tx.execute(
            "INSERT INTO pqvcs_hosted_store.recovery_snapshots(scope_key,snapshot_id,sequence,key_version,manifest,signature,ciphertext,custody_receipt) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
            &[&&self.scope_key[..], &&id[..], &sequence_i64, &key_version_i64, &manifest_bytes, &snapshot.signature, &snapshot.ciphertext, &receipt_bytes],
        )?;
        tx.commit()?;
        let _hold = self.hold_for_independent_verification(client);
        match self.load_recovery_snapshot(&id)? {
            Some(stored) if stored == *snapshot => Ok(id),
            _ => Err(CORRUPT),
        }
    }

    fn load_recovery_snapshot(
        &mut self,
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, StorageFailure> {
        let mut fresh = self.checkout()?;
        let row = fresh.query_opt(
            "SELECT manifest,signature,ciphertext FROM pqvcs_hosted_store.recovery_snapshots WHERE scope_key=$1 AND snapshot_id=$2",
            &[&&self.scope_key[..], &&snapshot_id[..]],
        )?;
        row.map(|row| {
            snapshot_from_row(
                &self.scope_key,
                snapshot_id,
                row.get(0),
                row.get(1),
                row.get(2),
            )
        })
        .transpose()
    }

    fn read_recovery_journal(
        &mut self,
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, StorageFailure> {
        let mut fresh = self.checkout()?;
        read_recovery_journal_on(&mut fresh, &self.scope_key, first, last)
    }

    fn record_recovery_key_rotation(
        &mut self,
        key: &WrappedRecoveryKey,
    ) -> Result<(), StorageFailure> {
        if validate_wrapped_key(&self.scope_key, key).is_err() {
            return Err(StorageFailure::BoundsExceeded);
        }
        let version_i64 = i64_exact(key.version)?;
        let previous_i64 = i64_exact(key.previous_version)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let existing = tx.query_opt(
            "SELECT previous_version,wrapped_key,custody_receipt FROM pqvcs_hosted_store.recovery_keys WHERE scope_key=$1 AND version=$2",
            &[&&self.scope_key[..], &version_i64],
        )?;
        if let Some(row) = existing {
            if key_matches(
                key,
                row.get(0),
                &row.get::<_, Vec<u8>>(1),
                &row.get::<_, Vec<u8>>(2),
            )? {
                tx.commit()?;
                return Ok(());
            }
            return Err(StorageFailure::AlreadyExists);
        }
        let latest = tx
            .query_one(
                "SELECT max(version) FROM pqvcs_hosted_store.recovery_keys WHERE scope_key=$1",
                &[&&self.scope_key[..]],
            )?
            .get::<_, Option<i64>>(0);
        if let Some(latest) = latest
            && key.previous_version != u64_exact(latest)?
        {
            return Err(StorageFailure::GenerationMismatch {
                expected: u64_exact(latest)?,
                actual: key.previous_version,
            });
        }
        tx.execute(
            "INSERT INTO pqvcs_hosted_store.recovery_keys(scope_key,version,previous_version,wrapped_key,custody_receipt) VALUES($1,$2,$3,$4,$5)",
            &[&&self.scope_key[..], &version_i64, &previous_i64, &key.wrapped_key, &key.custody_receipt],
        )?;
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let row = fresh
            .query_opt(
                "SELECT previous_version,wrapped_key,custody_receipt FROM pqvcs_hosted_store.recovery_keys WHERE scope_key=$1 AND version=$2",
                &[&&self.scope_key[..], &version_i64],
            )?
            .ok_or(CORRUPT)?;
        if key_matches(
            key,
            row.get(0),
            &row.get::<_, Vec<u8>>(1),
            &row.get::<_, Vec<u8>>(2),
        )? {
            Ok(())
        } else {
            Err(CORRUPT)
        }
    }

    fn begin_quarantine_restore(
        &mut self,
        restore_id: &[u8],
        snapshot_id: &[u8; 48],
    ) -> Result<u64, StorageFailure> {
        if restore_id.is_empty() || restore_id.len() > MAX_ID_BYTES {
            return Err(StorageFailure::BoundsExceeded);
        }
        let restore = restore_id.to_vec();
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let _ = ensure_head_tx(&mut tx, &self.scope_key)?;
        let existing = tx.query_opt(
            "SELECT snapshot_id,fence,status FROM pqvcs_hosted_store.recovery_restores WHERE scope_key=$1 AND restore_id=$2 FOR UPDATE",
            &[&&self.scope_key[..], &restore],
        )?;
        if let Some(row) = existing {
            let stored_id = array48(&row.get::<_, Vec<u8>>(0))?;
            let fence = u64_exact(row.get::<_, i64>(1))?;
            let status = row.get::<_, i16>(2);
            if stored_id == *snapshot_id && (status == 0 || status == 1) {
                tx.commit()?;
                return Ok(fence);
            }
            return Err(StorageFailure::AlreadyExists);
        }
        let fence = crate::fresh_fence(&mut tx)?;
        let fence_i64 = i64_exact(fence)?;
        let changed = tx.execute(
            "UPDATE pqvcs_hosted_store.recovery_heads SET writer_fence=$2 WHERE scope_key=$1",
            &[&&self.scope_key[..], &fence_i64],
        )?;
        if changed != 1 {
            return Err(CORRUPT);
        }
        tx.execute(
            "INSERT INTO pqvcs_hosted_store.recovery_restores(scope_key,restore_id,snapshot_id,fence,status) VALUES($1,$2,$3,$4,0)",
            &[&&self.scope_key[..], &restore, &&snapshot_id[..], &fence_i64],
        )?;
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let row = fresh.query_one(
            "SELECT fence FROM pqvcs_hosted_store.recovery_restores WHERE scope_key=$1 AND restore_id=$2 AND snapshot_id=$3 AND status=0",
            &[&&self.scope_key[..], &restore, &&snapshot_id[..]],
        )?;
        if u64_exact(row.get::<_, i64>(0))? == fence {
            Ok(fence)
        } else {
            Err(CORRUPT)
        }
    }

    fn mark_quarantine_restore_checked(
        &mut self,
        ready: &ReadyRestore,
    ) -> Result<(), StorageFailure> {
        if ready.restore_id.is_empty()
            || ready.restore_id.len() > MAX_ID_BYTES
            || ready.fence == 0
            || ready.key_version == 0
        {
            return Err(StorageFailure::BoundsExceeded);
        }
        i64_exact(ready.sequence)?;
        i64_exact(ready.key_version)?;
        let sequence_i64 = i64_exact(ready.sequence)?;
        let key_version_i64 = i64_exact(ready.key_version)?;
        let restore = ready.restore_id.clone();
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let (_, writer_fence) = read_head_tx(&mut tx, &self.scope_key)?;
        let row = tx
            .query_opt(
                "SELECT snapshot_id,fence,status,sequence,key_version,evidence_digest FROM pqvcs_hosted_store.recovery_restores WHERE scope_key=$1 AND restore_id=$2 FOR UPDATE",
                &[&&self.scope_key[..], &restore],
            )?
            .ok_or(StorageFailure::NotFound)?;
        if array48(&row.get::<_, Vec<u8>>(0))? != ready.snapshot_id {
            return Err(StorageFailure::AlreadyExists);
        }
        if u64_exact(row.get::<_, i64>(1))? != ready.fence {
            return Err(StorageFailure::FenceMismatch {
                expected: ready.fence,
                actual: u64_exact(row.get::<_, i64>(1))?,
            });
        }
        let status = row.get::<_, i16>(2);
        if status == 1 {
            let sequence_matches =
                row.get::<_, Option<i64>>(3).map(u64_exact).transpose()? == Some(ready.sequence);
            let key_matches =
                row.get::<_, Option<i64>>(4).map(u64_exact).transpose()? == Some(ready.key_version);
            let evidence_matches =
                row.get::<_, Option<Vec<u8>>>(5).as_deref() == Some(&ready.evidence_digest[..]);
            if sequence_matches && key_matches && evidence_matches {
                tx.commit()?;
                return Ok(());
            }
            return Err(StorageFailure::AlreadyExists);
        }
        if status != 0 {
            return Err(CORRUPT);
        }
        if writer_fence != ready.fence {
            return Err(StorageFailure::FenceMismatch {
                expected: ready.fence,
                actual: writer_fence,
            });
        }
        tx.execute(
            "UPDATE pqvcs_hosted_store.recovery_restores SET status=1,sequence=$3,key_version=$4,evidence_digest=$5 WHERE scope_key=$1 AND restore_id=$2 AND status=0",
            &[&&self.scope_key[..], &restore, &sequence_i64, &key_version_i64, &&ready.evidence_digest[..]],
        )?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
