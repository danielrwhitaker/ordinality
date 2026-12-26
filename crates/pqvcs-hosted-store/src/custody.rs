//! Independent custody coverage and acknowledgement binding (M8-1.7).
//!
//! This module composes the recovery sealing ports without owning plaintext,
//! signing keys, backup bytes or operator credentials. A coverage receipt is
//! constructed only after exact independent rereads, contiguous journal facts,
//! key availability, authenticated safety floors and operator-separation facts
//! have all checked out. Service code can require the resulting typed receipt
//! before representing a committed effect as acknowledged.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use pqvcs_server_error::StorageFailure;

use crate::recovery::{
    compare_safety_floors, AuthenticatedSafetyFloors, CustodyReceipt, IndependentRecoveryCustodian,
    RecoveryError, RecoveryJournalHead, RecoveryKeyCustody, RecoveryManifestAuthenticator,
    RecoveryStore, SafetyFloorAuthenticator, SafetyFloors, SealedJournalEntry, SealedSnapshot,
};
use crate::sha384;

const COVERAGE_STATEMENT_TAG: &[u8] = b"pqvcs/hosted-store/custody-coverage/v1\0";
const SEPARATION_TAG: &[u8] = b"pqvcs/hosted-store/operator-separation/v1\0";
const MAX_COVERAGE_SIGNATURE_BYTES: usize = 16_384;
const ARTIFACT_SNAPSHOT: u64 = 1;
const ARTIFACT_JOURNAL_ENTRY: u64 = 2;

/// One opaque operator or capability identity and its independently asserted domains.
///
/// The identifiers are evidence inputs, not proof by themselves. They are bound
/// into every coverage statement so a profile that cannot even represent distinct
/// administration, access and failure domains fails closed before bytes move.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CustodyOperator {
    /// Opaque capability/operator identifier.
    pub operator: [u8; 16],
    /// Domain in which administration is independently controlled.
    pub administration_domain: [u8; 16],
    /// Domain from which access is independently mediated.
    pub access_domain: [u8; 16],
    /// Failure domain independently observed for this capability.
    pub failure_domain: [u8; 16],
}

impl CustodyOperator {
    fn check(&self, role: &'static str) -> Result<(), CustodyCoverageError> {
        if self.operator == [0; 16]
            || self.administration_domain == [0; 16]
            || self.access_domain == [0; 16]
            || self.failure_domain == [0; 16]
        {
            return Err(CustodyCoverageError::OperatorSeparation(role));
        }
        Ok(())
    }

    fn encode(&self, role: &[u8], out: &mut Vec<u8>) {
        out.extend_from_slice(&(role.len() as u64).to_be_bytes());
        out.extend_from_slice(role);
        out.extend_from_slice(&self.operator);
        out.extend_from_slice(&self.administration_domain);
        out.extend_from_slice(&self.access_domain);
        out.extend_from_slice(&self.failure_domain);
    }
}

/// Validated separation facts for the six custody-sensitive capabilities.
///
/// Real lanes must still independently observe these domains. This type is the
/// local fail-closed contract: shared identifiers, shared administration, shared
/// access mediation or a shared failure domain are never treated as independent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyOperatorSeparation {
    signer: CustodyOperator,
    operator: CustodyOperator,
    backup_custodian: CustodyOperator,
    database_administrator: CustodyOperator,
    exporter: CustodyOperator,
    restore_approver: CustodyOperator,
}

impl CustodyOperatorSeparation {
    /// Validates distinct operators and pairwise-distinct administrative,
    /// access and failure domains for every custody-sensitive role.
    pub fn new(
        signer: CustodyOperator,
        operator: CustodyOperator,
        backup_custodian: CustodyOperator,
        database_administrator: CustodyOperator,
        exporter: CustodyOperator,
        restore_approver: CustodyOperator,
    ) -> Result<Self, CustodyCoverageError> {
        let separation = Self {
            signer,
            operator,
            backup_custodian,
            database_administrator,
            exporter,
            restore_approver,
        };
        separation.check()?;
        Ok(separation)
    }

    fn roles(&self) -> [(&'static str, &CustodyOperator); 6] {
        [
            ("signer", &self.signer),
            ("operator", &self.operator),
            ("backup-custodian", &self.backup_custodian),
            ("database-administrator", &self.database_administrator),
            ("exporter", &self.exporter),
            ("restore-approver", &self.restore_approver),
        ]
    }

    fn check(&self) -> Result<(), CustodyCoverageError> {
        let roles = self.roles();
        let mut operators = BTreeSet::new();
        let mut administration = BTreeSet::new();
        let mut access = BTreeSet::new();
        let mut failure = BTreeSet::new();
        for (role, operator) in roles {
            operator.check(role)?;
            if !operators.insert(operator.operator)
                || !administration.insert(operator.administration_domain)
                || !access.insert(operator.access_domain)
                || !failure.insert(operator.failure_domain)
            {
                return Err(CustodyCoverageError::OperatorSeparation(role));
            }
        }
        Ok(())
    }

    /// Returns the backup-custodian identity bound into coverage statements.
    pub const fn backup_custodian(&self) -> &CustodyOperator {
        &self.backup_custodian
    }

    /// Canonical fixed-order representation of the validated separation facts.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = SEPARATION_TAG.to_vec();
        for (role, operator) in self.roles() {
            operator.encode(role.as_bytes(), &mut out);
        }
        out
    }

    /// SHA-384 binding the exact validated separation facts.
    pub fn digest(&self) -> [u8; 48] {
        sha384(&self.canonical_bytes())
    }
}

/// Independent backup-custody port able to attest a canonical coverage statement.
///
/// Implementations must be in the separate backup custody failure domain. The
/// receipt is expected to be a signature or equivalent non-forgeable attestation
/// over `CoverageStatement::canonical_bytes`; opaque write success is not enough.
pub trait CoverageCustodian: IndependentRecoveryCustodian {
    /// Attests complete coverage of the exact canonical statement.
    ///
    /// Repeating this operation for the identical statement must be inert at the
    /// logical effect level: either return the same attestation or return a fresh
    /// non-mutating signature over the same bytes. It must never be used as a
    /// substitute write or as authorization for a different scope, sequence or head.
    fn attest_coverage(
        &self,
        statement: &CoverageStatement,
    ) -> Result<CustodyReceipt, RecoveryError>;
}

/// Verification of the backup custodian's coverage attestation under independent pins.
pub trait CoverageReceiptVerifier {
    /// Verifies the exact canonical statement/receipt pair.
    fn verify_coverage_receipt(&self, statement: &[u8], receipt: &[u8]) -> bool;
}

/// Artifact whose independent coverage was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageArtifact {
    /// A sealed snapshot at the journal head named in its manifest.
    Snapshot,
    /// One ordered committed journal entry and its required encrypted bytes.
    JournalEntry,
}

impl CoverageArtifact {
    fn number(self) -> u64 {
        match self {
            Self::Snapshot => ARTIFACT_SNAPSHOT,
            Self::JournalEntry => ARTIFACT_JOURNAL_ENTRY,
        }
    }
}

/// Canonical statement binding artifact, scope, journal head, key version,
/// compared floors and operator separation for one coverage receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageStatement {
    /// Exact hosted scope digest.
    pub scope: [u8; 48],
    /// Covered artifact kind.
    pub artifact: CoverageArtifact,
    /// Journal sequence represented by the artifact.
    pub sequence: u64,
    /// Journal hash-chain head at `sequence`.
    pub journal_head: [u8; 48],
    /// Scoped key version required by the covered ciphertext.
    pub key_version: u64,
    /// Snapshot identifier, or zero for a journal-entry statement.
    pub snapshot_id: [u8; 48],
    /// Floors carried by the covered snapshot or journal entry.
    pub covered_floors: SafetyFloors,
    /// Independently authenticated floors that had to be covered.
    pub required_floors: SafetyFloors,
    /// Digest of the validated operator-separation facts.
    pub separation_digest: [u8; 48],
    /// Backup-custodian identity bound to this statement.
    pub backup_custodian: [u8; 16],
}

impl CoverageStatement {
    /// Canonical fixed-width bytes covered by the independent custody receipt.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = COVERAGE_STATEMENT_TAG.to_vec();
        out.extend_from_slice(&self.scope);
        out.extend_from_slice(&self.artifact.number().to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.journal_head);
        out.extend_from_slice(&self.key_version.to_be_bytes());
        out.extend_from_slice(&self.snapshot_id);
        encode_floors(self.covered_floors, &mut out);
        encode_floors(self.required_floors, &mut out);
        out.extend_from_slice(&self.separation_digest);
        out.extend_from_slice(&self.backup_custodian);
        out
    }

    /// SHA-384 of the canonical statement.
    pub fn digest(&self) -> [u8; 48] {
        sha384(&self.canonical_bytes())
    }
}

/// Typed proof that independent coverage existed before acknowledgement.
///
/// Fields are private and there is no deserializer or public constructor. The
/// only way to obtain this value is successful completion of a coverage function
/// in this module, after exact rereads and receipt verification.
#[derive(Debug, Clone)]
pub struct CustodyCoverageReceipt {
    statement: CoverageStatement,
    attestation: CustodyReceipt,
}

impl CustodyCoverageReceipt {
    fn new(
        statement: CoverageStatement,
        attestation: CustodyReceipt,
    ) -> Result<Self, CustodyCoverageError> {
        if attestation.as_bytes().is_empty()
            || attestation.as_bytes().len() > MAX_COVERAGE_SIGNATURE_BYTES
        {
            return Err(CustodyCoverageError::InvalidCoverageReceipt);
        }
        Ok(Self {
            statement,
            attestation,
        })
    }

    /// Returns the exact validated coverage statement.
    pub const fn statement(&self) -> &CoverageStatement {
        &self.statement
    }

    /// Returns the independent attestation bytes for audit evidence.
    pub fn attestation(&self) -> &[u8] {
        self.attestation.as_bytes()
    }

    /// Digest binding both the canonical statement and independent attestation.
    pub fn digest(&self) -> [u8; 48] {
        let mut bytes = self.statement.canonical_bytes();
        bytes.extend_from_slice(&(self.attestation.as_bytes().len() as u64).to_be_bytes());
        bytes.extend_from_slice(self.attestation.as_bytes());
        sha384(&bytes)
    }
}

/// A committed but not yet acknowledged journal effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingCustodyAcknowledgement {
    scope: [u8; 48],
    sequence: u64,
    journal_head: [u8; 48],
}

impl PendingCustodyAcknowledgement {
    /// Creates a pending acknowledgement fact for one exact committed journal head.
    pub const fn new(scope: [u8; 48], sequence: u64, journal_head: [u8; 48]) -> Self {
        Self {
            scope,
            sequence,
            journal_head,
        }
    }

    /// Converts this pending fact into an acknowledgement only when the receipt
    /// is for the same scope, sequence and exact journal head.
    pub fn acknowledge(
        self,
        coverage: &CustodyCoverageReceipt,
    ) -> Result<CustodyAcknowledgement, CustodyCoverageError> {
        let statement = coverage.statement();
        if statement.artifact != CoverageArtifact::JournalEntry
            || statement.scope != self.scope
            || statement.sequence != self.sequence
            || statement.journal_head != self.journal_head
        {
            return Err(CustodyCoverageError::IncompleteCoverage(
                "acknowledgement-binding",
            ));
        }
        Ok(CustodyAcknowledgement {
            scope: self.scope,
            sequence: self.sequence,
            journal_head: self.journal_head,
            coverage_digest: coverage.digest(),
        })
    }
}

/// Acknowledgement proof constructible only from exact complete custody coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyAcknowledgement {
    scope: [u8; 48],
    sequence: u64,
    journal_head: [u8; 48],
    coverage_digest: [u8; 48],
}

impl CustodyAcknowledgement {
    /// Returns the covered scope digest.
    pub const fn scope(&self) -> &[u8; 48] {
        &self.scope
    }

    /// Returns the covered journal sequence.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the exact covered journal head.
    pub const fn journal_head(&self) -> &[u8; 48] {
        &self.journal_head
    }

    /// Returns the coverage receipt digest required for this acknowledgement.
    pub const fn coverage_digest(&self) -> &[u8; 48] {
        &self.coverage_digest
    }
}

/// Custody coverage validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustodyCoverageError {
    /// A bounded or canonical input was malformed.
    Malformed(&'static str),
    /// Operator independence facts are absent, shared or malformed.
    OperatorSeparation(&'static str),
    /// Sealing, journal, floor or key validation failed.
    Recovery(RecoveryError),
    /// Durable recovery storage failed or contradicted its read-back.
    Storage(StorageFailure),
    /// Exact independent coverage is incomplete or does not bind the artifact.
    IncompleteCoverage(&'static str),
    /// The coverage attestation is missing, malformed or cryptographically invalid.
    InvalidCoverageReceipt,
}

impl CustodyCoverageError {
    /// Stable machine-readable custody coverage error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "ERR_CUSTODY_COVERAGE_MALFORMED",
            Self::OperatorSeparation(_) => "ERR_CUSTODY_OPERATOR_SEPARATION",
            Self::Recovery(error) => error.code(),
            Self::Storage(error) => error.code(),
            Self::IncompleteCoverage(_) => "ERR_CUSTODY_COVERAGE_INCOMPLETE",
            Self::InvalidCoverageReceipt => "ERR_CUSTODY_COVERAGE_RECEIPT",
        }
    }
}

impl fmt::Display for CustodyCoverageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(field)
            | Self::OperatorSeparation(field)
            | Self::IncompleteCoverage(field) => write!(f, "{}: {field}", self.code()),
            Self::Recovery(error) => write!(f, "{error}"),
            Self::Storage(error) => write!(f, "{}: {error:?}", self.code()),
            Self::InvalidCoverageReceipt => f.write_str(self.code()),
        }
    }
}

impl Error for CustodyCoverageError {}

impl From<RecoveryError> for CustodyCoverageError {
    fn from(error: RecoveryError) -> Self {
        Self::Recovery(error)
    }
}

impl From<StorageFailure> for CustodyCoverageError {
    fn from(error: StorageFailure) -> Self {
        Self::Storage(error)
    }
}

fn encode_floor(floor: crate::recovery::SafetyFloor, out: &mut Vec<u8>) {
    out.extend_from_slice(&floor.revision.to_be_bytes());
    out.extend_from_slice(&floor.digest);
}

fn encode_floors(floors: SafetyFloors, out: &mut Vec<u8>) {
    encode_floor(floors.policy, out);
    encode_floor(floors.roster, out);
    encode_floor(floors.publication, out);
    encode_floor(floors.writer_fence, out);
    encode_floor(floors.deletion, out);
    encode_floor(floors.revocation, out);
    encode_floor(floors.cancellation, out);
}

fn check_key_available<K: RecoveryKeyCustody + ?Sized>(
    keys: &K,
    scope: &[u8; 48],
    version: u64,
) -> Result<(), CustodyCoverageError> {
    if version == 0 || !keys.key_available(scope, version) {
        return Err(RecoveryError::KeyUnavailable.into());
    }
    let active = keys.active_key_version(scope)?;
    if active < version {
        return Err(RecoveryError::KeyUnavailable.into());
    }
    Ok(())
}

fn check_journal_entry(entry: &SealedJournalEntry) -> Result<(), CustodyCoverageError> {
    if entry.sequence == 0
        || entry.key_version == 0
        || entry.ciphertext.is_empty()
        || entry.ciphertext.len() > crate::recovery::MAX_RECOVERY_BYTES
    {
        return Err(CustodyCoverageError::Malformed("journal fields"));
    }
    if sha384(&entry.canonical_bytes()) != entry.entry_hash {
        return Err(RecoveryError::JournalConflict {
            sequence: entry.sequence,
        }
        .into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JournalCoveragePlan {
    Append,
    ReconcileIndependentCopy,
    AlreadyCovered,
}

fn journal_coverage_plan(
    local: RecoveryJournalHead,
    independent: RecoveryJournalHead,
    entry: &SealedJournalEntry,
) -> Result<JournalCoveragePlan, CustodyCoverageError> {
    let next = local
        .sequence
        .checked_add(1)
        .ok_or(CustodyCoverageError::Malformed("journal sequence overflow"))?;
    let binds_next = entry.sequence == next && entry.previous_hash == local.hash;
    if local == independent && binds_next {
        return Ok(JournalCoveragePlan::Append);
    }
    if independent.sequence == entry.sequence && independent.hash == entry.entry_hash && binds_next
    {
        return Ok(JournalCoveragePlan::ReconcileIndependentCopy);
    }
    if local.sequence == entry.sequence && local.hash == entry.entry_hash && independent == local {
        return Ok(JournalCoveragePlan::AlreadyCovered);
    }
    if entry.sequence > next {
        return Err(RecoveryError::JournalGap {
            expected: next,
            actual: entry.sequence,
        }
        .into());
    }
    Err(RecoveryError::JournalConflict {
        sequence: entry.sequence,
    }
    .into())
}

fn attested_receipt<C: CoverageCustodian + ?Sized, V: CoverageReceiptVerifier + ?Sized>(
    custodian: &C,
    verifier: &V,
    statement: CoverageStatement,
) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
    let bytes = statement.canonical_bytes();
    let attestation = custodian.attest_coverage(&statement)?;
    if attestation.as_bytes().is_empty()
        || attestation.as_bytes().len() > MAX_COVERAGE_SIGNATURE_BYTES
        || !verifier.verify_coverage_receipt(&bytes, attestation.as_bytes())
    {
        return Err(CustodyCoverageError::InvalidCoverageReceipt);
    }
    CustodyCoverageReceipt::new(statement, attestation)
}

fn authenticated_required_floors<C, F>(
    custodian: &C,
    scope: &[u8; 48],
    verifier: &F,
) -> Result<AuthenticatedSafetyFloors, CustodyCoverageError>
where
    C: CoverageCustodian + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
{
    let signed = custodian.safety_floors(scope)?;
    Ok(AuthenticatedSafetyFloors::verify(
        &signed, *scope, verifier,
    )?)
}

/// Covers one ordered committed journal entry in independent custody before acknowledgement.
///
/// The arguments are independent ports and are deliberately not grouped into a
/// service-level context object owned by this lower-level crate.
///
/// The function accepts the normal append case, reconciles an exact independent
/// copy left by a crash before local append, and rereads an already covered exact
/// retry without mutating the journal. Any gap, conflict, missing key, missing
/// floor coverage or invalid coverage attestation returns an error and yields no
/// receipt, so no safe API consumer can construct an acknowledgement.
#[allow(clippy::too_many_arguments)]
pub fn cover_journal_entry_before_ack<
    S: RecoveryStore + ?Sized,
    C: CoverageCustodian + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
    K: RecoveryKeyCustody + ?Sized,
    V: CoverageReceiptVerifier + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    floor_authenticator: &F,
    keys: &K,
    receipt_verifier: &V,
    separation: &CustodyOperatorSeparation,
    entry: &SealedJournalEntry,
) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
    cover_journal_entry_before_ack_inner(
        store,
        custodian,
        floor_authenticator,
        keys,
        receipt_verifier,
        separation,
        entry,
        None,
    )
}

/// Same as [`cover_journal_entry_before_ack`], additionally recording
/// `coverage_digest` in the store's durable digest index atomically with the
/// local journal append.
#[allow(clippy::too_many_arguments)]
pub fn cover_journal_entry_before_ack_with_digest<
    S: RecoveryStore + ?Sized,
    C: CoverageCustodian + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
    K: RecoveryKeyCustody + ?Sized,
    V: CoverageReceiptVerifier + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    floor_authenticator: &F,
    keys: &K,
    receipt_verifier: &V,
    separation: &CustodyOperatorSeparation,
    entry: &SealedJournalEntry,
    coverage_digest: &[u8; 48],
) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
    cover_journal_entry_before_ack_inner(
        store,
        custodian,
        floor_authenticator,
        keys,
        receipt_verifier,
        separation,
        entry,
        Some(coverage_digest),
    )
}

#[allow(clippy::too_many_arguments)]
fn cover_journal_entry_before_ack_inner<
    S: RecoveryStore + ?Sized,
    C: CoverageCustodian + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
    K: RecoveryKeyCustody + ?Sized,
    V: CoverageReceiptVerifier + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    floor_authenticator: &F,
    keys: &K,
    receipt_verifier: &V,
    separation: &CustodyOperatorSeparation,
    entry: &SealedJournalEntry,
    coverage_digest: Option<&[u8; 48]>,
) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
    separation.check()?;
    check_journal_entry(entry)?;
    check_key_available(keys, &entry.scope, entry.key_version)?;

    let local_before = store.recovery_journal_head()?;
    let independent_before = custodian.journal_head(&entry.scope)?;
    let plan = journal_coverage_plan(local_before, independent_before, entry)?;

    if plan == JournalCoveragePlan::Append {
        // A fresh independent write must complete before its bytes are reread and
        // attested. Exact copies already present after a crash are not rewritten.
        let _write_receipt = custodian.store_journal_entry(entry)?;
    }
    let remote = custodian.read_journal(&entry.scope, entry.sequence, entry.sequence)?;
    if remote.as_slice() != std::slice::from_ref(entry) {
        return Err(CustodyCoverageError::IncompleteCoverage("journal-reread"));
    }

    let required = authenticated_required_floors(custodian, &entry.scope, floor_authenticator)?;
    let required_floors = required.floors();
    compare_safety_floors(entry.floors, required)?;

    let statement = CoverageStatement {
        scope: entry.scope,
        artifact: CoverageArtifact::JournalEntry,
        sequence: entry.sequence,
        journal_head: entry.entry_hash,
        key_version: entry.key_version,
        snapshot_id: [0; 48],
        covered_floors: entry.floors,
        required_floors,
        separation_digest: separation.digest(),
        backup_custodian: separation.backup_custodian().operator,
    };
    let coverage = attested_receipt(custodian, receipt_verifier, statement)?;

    if plan != JournalCoveragePlan::AlreadyCovered {
        // The durable local copy records the verified coverage attestation. This
        // also gives crash reconciliation a nonempty receipt without requiring a
        // second write to immutable independent custody.
        let appended = match coverage_digest {
            Some(digest) => {
                store.append_recovery_journal_with_digest(entry, &coverage.attestation, digest)?
            }
            None => store.append_recovery_journal(entry, &coverage.attestation)?,
        };
        if appended.sequence != entry.sequence || appended.hash != entry.entry_hash {
            return Err(CustodyCoverageError::IncompleteCoverage("journal-append"));
        }
    }

    let local_after = store.recovery_journal_head()?;
    let independent_after = custodian.journal_head(&entry.scope)?;
    if local_after != independent_after
        || local_after.sequence != entry.sequence
        || local_after.hash != entry.entry_hash
    {
        return Err(CustodyCoverageError::IncompleteCoverage("journal-head"));
    }
    Ok(coverage)
}

fn check_snapshot_shape<A: RecoveryManifestAuthenticator + ?Sized>(
    snapshot: &SealedSnapshot,
    expected_scope: &[u8; 48],
    auth: &A,
) -> Result<(), CustodyCoverageError> {
    let bytes = snapshot.manifest.canonical_bytes();
    if crate::recovery::SnapshotManifest::decode(&bytes)? != snapshot.manifest
        || &snapshot.manifest.scope != expected_scope
    {
        return Err(RecoveryError::ScopeMismatch.into());
    }
    if snapshot.ciphertext.is_empty()
        || snapshot.ciphertext.len() > crate::recovery::MAX_RECOVERY_BYTES
        || u64::try_from(snapshot.ciphertext.len()).ok() != Some(snapshot.manifest.ciphertext_len)
        || sha384(&snapshot.ciphertext) != snapshot.manifest.ciphertext_digest
    {
        return Err(RecoveryError::CorruptManifest.into());
    }
    if snapshot.signature.is_empty()
        || snapshot.signature.len() > MAX_COVERAGE_SIGNATURE_BYTES
        || !auth.verify(expected_scope, &bytes, &snapshot.signature)
    {
        return Err(RecoveryError::InvalidSignature.into());
    }
    Ok(())
}

/// Covers one sealed snapshot in independent custody and binds it to the exact current journal head.
///
/// The arguments are independent ports and are deliberately not grouped into a
/// service-level context object owned by this lower-level crate.
///
/// A snapshot at a stale or mismatched head is not current recovery coverage and
/// returns no receipt. The plaintext is not opened here: ciphertext shape,
/// manifest signature, key availability, exact independent reread and journal-head
/// equality are the coverage properties needed before the snapshot may be used as
/// a recovery anchor. Exact copies already present after a crash or retry are
/// reread without being rewritten.
#[allow(clippy::too_many_arguments)]
pub fn cover_snapshot_before_ack<
    S: RecoveryStore + ?Sized,
    C: CoverageCustodian + ?Sized,
    M: RecoveryManifestAuthenticator + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
    K: RecoveryKeyCustody + ?Sized,
    V: CoverageReceiptVerifier + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    manifest_authenticator: &M,
    floor_authenticator: &F,
    keys: &K,
    receipt_verifier: &V,
    separation: &CustodyOperatorSeparation,
    snapshot: &SealedSnapshot,
) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
    separation.check()?;
    let scope = snapshot.manifest.scope;
    let snapshot_id = snapshot.manifest.id();
    check_snapshot_shape(snapshot, &scope, manifest_authenticator)?;
    check_key_available(keys, &scope, snapshot.manifest.key_version)?;

    let local_head = store.recovery_journal_head()?;
    let independent_head = custodian.journal_head(&scope)?;
    if local_head != independent_head
        || local_head.sequence != snapshot.manifest.sequence
        || local_head.hash != snapshot.manifest.journal_head
    {
        return Err(CustodyCoverageError::IncompleteCoverage("snapshot-head"));
    }

    let local_before = store.load_recovery_snapshot(&snapshot_id)?;
    let local_missing = match local_before {
        None => true,
        Some(existing) if existing == *snapshot => false,
        Some(_) => return Err(RecoveryError::CorruptManifest.into()),
    };
    match custodian.read_snapshot(&scope, &snapshot_id)? {
        None => {
            let _write_receipt = custodian.store_snapshot(snapshot)?;
        }
        Some(existing) if existing == *snapshot => {}
        Some(_) => return Err(RecoveryError::CorruptManifest.into()),
    }
    let remote = custodian.read_snapshot(&scope, &snapshot_id)?;
    if remote.as_ref() != Some(snapshot) {
        return Err(CustodyCoverageError::IncompleteCoverage("snapshot-reread"));
    }

    let required = authenticated_required_floors(custodian, &scope, floor_authenticator)?;
    let required_floors = required.floors();
    compare_safety_floors(snapshot.manifest.floors, required)?;

    let statement = CoverageStatement {
        scope,
        artifact: CoverageArtifact::Snapshot,
        sequence: snapshot.manifest.sequence,
        journal_head: snapshot.manifest.journal_head,
        key_version: snapshot.manifest.key_version,
        snapshot_id,
        covered_floors: snapshot.manifest.floors,
        required_floors,
        separation_digest: separation.digest(),
        backup_custodian: separation.backup_custodian().operator,
    };
    let coverage = attested_receipt(custodian, receipt_verifier, statement)?;

    if local_missing {
        let stored_id = store.store_recovery_snapshot(snapshot, &coverage.attestation)?;
        if stored_id != snapshot_id {
            return Err(CustodyCoverageError::IncompleteCoverage("snapshot-store"));
        }
    }
    let local_reread = store.load_recovery_snapshot(&snapshot_id)?;
    if local_reread.as_ref() != Some(snapshot) {
        return Err(CustodyCoverageError::IncompleteCoverage(
            "snapshot-local-reread",
        ));
    }
    Ok(coverage)
}

#[cfg(test)]
mod tests;
