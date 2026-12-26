//! Hosted repository enrollment previews and local sync pins (M6 task 1.1).
//!
//! Enrollment is an explicit local trust decision, never the side effect of a
//! URL, invitation, Git remote or hosted response. This module canonicalizes
//! the exact scope, grants, transfer choices, evidence classes and retention
//! terms shown before enrollment. The digest of those bytes is the pin an
//! approval must repeat. The local pin also separates sync health from the
//! active policy pin: disabling sync stops transfers while leaving policy and
//! proof bytes unchanged.
//!
//! The module is sans-I/O. It does not authenticate a network caller, fetch a
//! service document or decide that any policy signature is valid; those are
//! adapter and policy-distribution responsibilities.

use std::collections::BTreeSet;
use std::fmt;

use crate::rec_codec::{
    check_record_size, put_b, put_n, put_u64, Reader, RecordError, RecordErrorKind,
};
use crate::sha384;

/// Canonical enrollment-preview record tag (v2), including its terminal NUL.
pub const PREVIEW_TAG: &[u8] = b"pqvcs/hosted-enrollment-preview/v2\0";
/// Legacy v1 enrollment-preview record tag (pre-target), accepted on decode only.
pub const PREVIEW_TAG_V1: &[u8] = b"pqvcs/hosted-enrollment-preview/v1\0";
/// Canonical local enrollment-pin record tag (v2), including its terminal NUL.
pub const PIN_TAG: &[u8] = b"pqvcs/hosted-enrollment-pin/v2\0";
/// Legacy v1 local enrollment-pin record tag (pre-target, pre-`policy_id`), accepted on decode only.
pub const PIN_TAG_V1: &[u8] = b"pqvcs/hosted-enrollment-pin/v1\0";
/// Maximum bytes in the repository hash-algorithm or signature-profile names.
pub const MAX_HOSTED_NAME_BYTES: usize = 128;
/// Maximum grants or evidence classes in one preview.
pub const MAX_HOSTED_CHOICES: usize = 32;

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

fn malformed(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::Malformed, at)
}

/// Exact Ordinality repository identity enrolled in a team scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostedRepositoryIdentity {
    /// Ordinality repository identifier.
    pub repository_id: [u8; 16],
    /// Repository format number.
    pub format: u64,
    /// Repository object hash algorithm name.
    pub hash_algorithm: Vec<u8>,
    /// Repository signature profile identifier.
    pub signature_profile: Vec<u8>,
}

impl HostedRepositoryIdentity {
    /// Constructs a validated identity.
    pub fn new(
        repository_id: [u8; 16],
        format: u64,
        hash_algorithm: Vec<u8>,
        signature_profile: Vec<u8>,
    ) -> Result<Self, HostedEnrollmentError> {
        let identity = Self {
            repository_id,
            format,
            hash_algorithm,
            signature_profile,
        };
        if identity.valid() {
            Ok(identity)
        } else {
            Err(HostedEnrollmentError::MalformedInput("repository identity"))
        }
    }

    fn valid(&self) -> bool {
        self.format != 0
            && !self.hash_algorithm.is_empty()
            && self.hash_algorithm.len() <= MAX_HOSTED_NAME_BYTES
            && !self.signature_profile.is_empty()
            && self.signature_profile.len() <= MAX_HOSTED_NAME_BYTES
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.repository_id)?;
        put_u64(out, self.format);
        put_b(out, &self.hash_algorithm)?;
        put_b(out, &self.signature_profile)?;
        Ok(())
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let repository_id = reader.d()?;
        let format = reader.u64()?;
        let hash_at = reader.pos();
        let hash_algorithm = reader.b_max(MAX_HOSTED_NAME_BYTES)?.bytes.to_vec();
        let profile_at = reader.pos();
        let signature_profile = reader.b_max(MAX_HOSTED_NAME_BYTES)?.bytes.to_vec();
        if format == 0 {
            return Err(invalid(hash_at));
        }
        if hash_algorithm.is_empty() {
            return Err(invalid(hash_at));
        }
        if signature_profile.is_empty() {
            return Err(invalid(profile_at));
        }
        Ok(Self {
            repository_id,
            format,
            hash_algorithm,
            signature_profile,
        })
    }
}

/// Complete team/repository/target scope checked on every hosted operation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostedScope {
    /// Opaque hosted team identifier.
    pub team_id: [u8; 16],
    /// Exact Ordinality repository identity.
    pub repository: HostedRepositoryIdentity,
    /// Authority journal identifier.
    pub authority_journal_id: [u8; 16],
    /// Target log or ref identifier.
    pub target_log_id: [u8; 16],
    /// Canonical branch or target-log name bytes pinned at enrollment.
    pub target: Vec<u8>,
}

impl HostedScope {
    /// Constructs a validated scope.
    pub fn new(
        team_id: [u8; 16],
        repository: HostedRepositoryIdentity,
        authority_journal_id: [u8; 16],
        target_log_id: [u8; 16],
        target: Vec<u8>,
    ) -> Result<Self, HostedEnrollmentError> {
        if target.is_empty() || target.len() > 4_096 {
            return Err(HostedEnrollmentError::MalformedInput("target"));
        }
        Ok(Self {
            team_id,
            repository,
            authority_journal_id,
            target_log_id,
            target,
        })
    }

    /// Appends the canonical scope bytes.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.team_id)?;
        self.repository.encode(out)?;
        put_b(out, &self.authority_journal_id)?;
        put_b(out, &self.target_log_id)?;
        put_b(out, &self.target)?;
        Ok(())
    }

    /// Encodes this scope canonically.
    pub fn encode_vec(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        self.encode(&mut out)?;
        Ok(out)
    }

    fn encode_v1(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.team_id)?;
        self.repository.encode(out)?;
        put_b(out, &self.authority_journal_id)?;
        put_b(out, &self.target_log_id)?;
        Ok(())
    }

    /// Decodes a canonical exact hosted scope.
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        Ok(Self {
            team_id: reader.d()?,
            repository: HostedRepositoryIdentity::decode(reader)?,
            authority_journal_id: reader.d()?,
            target_log_id: reader.d()?,
            target: {
                let at = reader.pos();
                let target = reader.b_max(4_096)?.bytes.to_vec();
                if target.is_empty() {
                    return Err(invalid(at));
                }
                target
            },
        })
    }

    fn decode_v1(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        Ok(Self {
            team_id: reader.d()?,
            repository: HostedRepositoryIdentity::decode(reader)?,
            authority_journal_id: reader.d()?,
            target_log_id: reader.d()?,
            target: Vec::new(),
        })
    }
}

/// One independently opted-in hosted transfer class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransferKind {
    /// Signed policy distribution.
    PolicyDistribution,
    /// Witness-operation requests and receipt collection.
    WitnessOperations,
    /// Selected evidence retention.
    EvidenceRetention,
    /// Review-projection sharing.
    ReviewSharing,
}

impl TransferKind {
    /// Stable lowercase diagnostic and CLI name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::PolicyDistribution => "policy-distribution",
            Self::WitnessOperations => "witness-operations",
            Self::EvidenceRetention => "evidence-retention",
            Self::ReviewSharing => "review-sharing",
        }
    }

    /// Parses a stable lowercase name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "policy-distribution" => Some(Self::PolicyDistribution),
            "witness-operations" => Some(Self::WitnessOperations),
            "evidence-retention" => Some(Self::EvidenceRetention),
            "review-sharing" => Some(Self::ReviewSharing),
            _ => None,
        }
    }
}

/// Independent transfer choices shown and pinned at enrollment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransferChoices {
    /// Signed policy distribution may be transferred.
    pub policy_distribution: bool,
    /// Witness operations may be transferred.
    pub witness_operations: bool,
    /// Selected evidence retention may be transferred.
    pub evidence_retention: bool,
    /// Review sharing may be transferred.
    pub review_sharing: bool,
}

impl TransferChoices {
    /// Choices with every transfer disabled.
    pub const fn none() -> Self {
        Self {
            policy_distribution: false,
            witness_operations: false,
            evidence_retention: false,
            review_sharing: false,
        }
    }

    /// Whether at least one transfer class is opted in.
    pub const fn any(self) -> bool {
        self.policy_distribution
            || self.witness_operations
            || self.evidence_retention
            || self.review_sharing
    }

    /// Whether a transfer class was explicitly selected.
    pub const fn permits(self, kind: TransferKind) -> bool {
        match kind {
            TransferKind::PolicyDistribution => self.policy_distribution,
            TransferKind::WitnessOperations => self.witness_operations,
            TransferKind::EvidenceRetention => self.evidence_retention,
            TransferKind::ReviewSharing => self.review_sharing,
        }
    }

    /// Returns a copy with `kind` selected.
    pub fn with(mut self, kind: TransferKind) -> Self {
        match kind {
            TransferKind::PolicyDistribution => self.policy_distribution = true,
            TransferKind::WitnessOperations => self.witness_operations = true,
            TransferKind::EvidenceRetention => self.evidence_retention = true,
            TransferKind::ReviewSharing => self.review_sharing = true,
        }
        self
    }

    fn encode(&self, out: &mut Vec<u8>) {
        put_u64(out, u64::from(self.policy_distribution));
        put_u64(out, u64::from(self.witness_operations));
        put_u64(out, u64::from(self.evidence_retention));
        put_u64(out, u64::from(self.review_sharing));
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let mut booleans = [false; 4];
        for slot in &mut booleans {
            *slot = match reader.u64()? {
                0 => false,
                1 => true,
                _ => return Err(invalid(reader.pos().saturating_sub(1))),
            };
        }
        Ok(Self {
            policy_distribution: booleans[0],
            witness_operations: booleans[1],
            evidence_retention: booleans[2],
            review_sharing: booleans[3],
        })
    }
}

/// A separately checked hosted operation grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostedGrant {
    /// Read enrolled policy and scoped hosted metadata.
    EnrolledReader,
    /// Publish signed policy releases.
    PolicyPublisher,
    /// Submit scoped witness-operation requests.
    WitnessSubmitter,
    /// Write explicitly selected evidence.
    EvidenceWriter,
    /// Read retained evidence.
    EvidenceReader,
    /// Create, retry and download exports.
    Exporter,
    /// Claim and update review subjects.
    Reviewer,
    /// Administer retention and revoke hosted roles.
    RetentionAdministrator,
    /// Read scoped audit metadata.
    AuditReader,
}

impl HostedGrant {
    const fn code(self) -> u64 {
        match self {
            Self::EnrolledReader => 1,
            Self::PolicyPublisher => 2,
            Self::WitnessSubmitter => 3,
            Self::EvidenceWriter => 4,
            Self::EvidenceReader => 5,
            Self::Exporter => 6,
            Self::Reviewer => 7,
            Self::RetentionAdministrator => 8,
            Self::AuditReader => 9,
        }
    }

    fn from_code(code: u64, at: usize) -> Result<Self, RecordError> {
        match code {
            1 => Ok(Self::EnrolledReader),
            2 => Ok(Self::PolicyPublisher),
            3 => Ok(Self::WitnessSubmitter),
            4 => Ok(Self::EvidenceWriter),
            5 => Ok(Self::EvidenceReader),
            6 => Ok(Self::Exporter),
            7 => Ok(Self::Reviewer),
            8 => Ok(Self::RetentionAdministrator),
            9 => Ok(Self::AuditReader),
            _ => Err(invalid(at)),
        }
    }

    /// Stable lowercase diagnostic and CLI name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::EnrolledReader => "enrolled-reader",
            Self::PolicyPublisher => "policy-publisher",
            Self::WitnessSubmitter => "witness-submitter",
            Self::EvidenceWriter => "evidence-writer",
            Self::EvidenceReader => "evidence-reader",
            Self::Exporter => "exporter",
            Self::Reviewer => "reviewer",
            Self::RetentionAdministrator => "retention-administrator",
            Self::AuditReader => "audit-reader",
        }
    }

    /// Parses a stable lowercase name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "enrolled-reader" => Some(Self::EnrolledReader),
            "policy-publisher" => Some(Self::PolicyPublisher),
            "witness-submitter" => Some(Self::WitnessSubmitter),
            "evidence-writer" => Some(Self::EvidenceWriter),
            "evidence-reader" => Some(Self::EvidenceReader),
            "exporter" => Some(Self::Exporter),
            "reviewer" => Some(Self::Reviewer),
            "retention-administrator" => Some(Self::RetentionAdministrator),
            "audit-reader" => Some(Self::AuditReader),
            _ => None,
        }
    }
}

/// Pilot data classes that may leave the client when explicitly selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceClass {
    /// Team and repository enrollment metadata.
    EnrollmentMetadata,
    /// Canonical signed policy release bytes and distribution evidence.
    PolicyReleases,
    /// Accepted `.ocp` proof bytes.
    AcceptedProofBytes,
    /// Public ACW evidence in the proof closure.
    AcwEvidence,
    /// Witness evidence in the proof closure.
    WitnessEvidence,
    /// Read-only dependency objects in the proof closure.
    DependencyObjects,
    /// Labeled refusal reports, never success-shaped proof bytes.
    RefusalReports,
    /// Observed Git mapping facts.
    GitMappingObservations,
    /// Derived review events.
    ReviewEvents,
    /// Scoped service audit metadata without raw payloads or credentials.
    ServiceAuditMetadata,
}

impl EvidenceClass {
    /// Stable numeric encoding used by adapter records.
    pub const fn code(self) -> u64 {
        match self {
            Self::EnrollmentMetadata => 1,
            Self::PolicyReleases => 2,
            Self::AcceptedProofBytes => 3,
            Self::AcwEvidence => 4,
            Self::WitnessEvidence => 5,
            Self::DependencyObjects => 6,
            Self::RefusalReports => 7,
            Self::GitMappingObservations => 8,
            Self::ReviewEvents => 9,
            Self::ServiceAuditMetadata => 10,
        }
    }

    /// Decodes a stable numeric evidence-class encoding.
    pub fn from_code(code: u64, at: usize) -> Result<Self, RecordError> {
        match code {
            1 => Ok(Self::EnrollmentMetadata),
            2 => Ok(Self::PolicyReleases),
            3 => Ok(Self::AcceptedProofBytes),
            4 => Ok(Self::AcwEvidence),
            5 => Ok(Self::WitnessEvidence),
            6 => Ok(Self::DependencyObjects),
            7 => Ok(Self::RefusalReports),
            8 => Ok(Self::GitMappingObservations),
            9 => Ok(Self::ReviewEvents),
            10 => Ok(Self::ServiceAuditMetadata),
            _ => Err(invalid(at)),
        }
    }

    /// Stable lowercase diagnostic and CLI name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::EnrollmentMetadata => "enrollment-metadata",
            Self::PolicyReleases => "policy-releases",
            Self::AcceptedProofBytes => "accepted-proof-bytes",
            Self::AcwEvidence => "acw-evidence",
            Self::WitnessEvidence => "witness-evidence",
            Self::DependencyObjects => "dependency-objects",
            Self::RefusalReports => "refusal-reports",
            Self::GitMappingObservations => "git-mapping-observations",
            Self::ReviewEvents => "review-events",
            Self::ServiceAuditMetadata => "service-audit-metadata",
        }
    }

    /// Parses a stable lowercase name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "enrollment-metadata" => Some(Self::EnrollmentMetadata),
            "policy-releases" => Some(Self::PolicyReleases),
            "accepted-proof-bytes" => Some(Self::AcceptedProofBytes),
            "acw-evidence" => Some(Self::AcwEvidence),
            "witness-evidence" => Some(Self::WitnessEvidence),
            "dependency-objects" => Some(Self::DependencyObjects),
            "refusal-reports" => Some(Self::RefusalReports),
            "git-mapping-observations" => Some(Self::GitMappingObservations),
            "review-events" => Some(Self::ReviewEvents),
            "service-audit-metadata" => Some(Self::ServiceAuditMetadata),
            _ => None,
        }
    }
}

/// Disclosed retention and cancellation-export terms pinned at intake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RetentionTerms {
    /// Evidence retention term in logical milliseconds.
    pub retention_ms: u64,
    /// Post-cancellation export window in logical milliseconds.
    pub cancellation_export_ms: u64,
}

/// Complete enrollment preview whose exact bytes are approved and pinned.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EnrollmentPreview {
    /// Complete hosted scope.
    pub scope: HostedScope,
    /// Trusted policy publisher key identifier. This is pinning input, not a signature check.
    pub trusted_policy_publisher: [u8; 48],
    /// Requested independent grants.
    pub requested_grants: BTreeSet<HostedGrant>,
    /// Independently selected transfer classes.
    pub transfer_choices: TransferChoices,
    /// Data classes approved for transfer.
    pub selected_evidence: BTreeSet<EvidenceClass>,
    /// Disclosed retention and cancellation terms.
    pub retention_terms: RetentionTerms,
    /// Digest of the policy-pinned witness roster.
    pub witness_roster_digest: [u8; 48],
}

impl EnrollmentPreview {
    /// Constructs and validates a complete preview.
    pub fn new(
        scope: HostedScope,
        trusted_policy_publisher: [u8; 48],
        requested_grants: BTreeSet<HostedGrant>,
        transfer_choices: TransferChoices,
        selected_evidence: BTreeSet<EvidenceClass>,
        retention_terms: RetentionTerms,
        witness_roster_digest: [u8; 48],
    ) -> Result<Self, HostedEnrollmentError> {
        let preview = Self {
            scope,
            trusted_policy_publisher,
            requested_grants,
            transfer_choices,
            selected_evidence,
            retention_terms,
            witness_roster_digest,
        };
        if preview.valid() {
            Ok(preview)
        } else {
            Err(HostedEnrollmentError::MalformedInput("enrollment preview"))
        }
    }

    fn valid(&self) -> bool {
        !self.requested_grants.is_empty()
            && self.requested_grants.len() <= MAX_HOSTED_CHOICES
            && self.transfer_choices.any()
            && !self.selected_evidence.is_empty()
            && self.selected_evidence.len() <= MAX_HOSTED_CHOICES
    }

    /// Appends canonical preview bytes.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        if self.scope.target.is_empty() {
            out.extend_from_slice(PREVIEW_TAG_V1);
            self.scope.encode_v1(out)?;
        } else {
            out.extend_from_slice(PREVIEW_TAG);
            self.scope.encode(out)?;
        }
        put_b(out, &self.trusted_policy_publisher)?;
        put_n(out, self.requested_grants.len())?;
        for grant in &self.requested_grants {
            put_u64(out, grant.code());
        }
        self.transfer_choices.encode(out);
        put_n(out, self.selected_evidence.len())?;
        for class in &self.selected_evidence {
            put_u64(out, class.code());
        }
        put_u64(out, self.retention_terms.retention_ms);
        put_u64(out, self.retention_terms.cancellation_export_ms);
        put_b(out, &self.witness_roster_digest)?;
        Ok(())
    }

    /// Returns canonical preview bytes.
    pub fn encode_vec(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        self.encode(&mut out)?;
        Ok(out)
    }

    /// Decodes canonical preview bytes (v2 or legacy v1) with strict trailing-byte and bound checks.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.starts_with(PREVIEW_TAG) {
            Self::decode_with_tag(bytes, PREVIEW_TAG, false)
        } else if bytes.starts_with(PREVIEW_TAG_V1) {
            Self::decode_with_tag(bytes, PREVIEW_TAG_V1, true)
        } else {
            check_record_size(bytes)?;
            let mut reader = Reader::new(bytes);
            reader.tag(PREVIEW_TAG)?;
            unreachable!("tag mismatch must return an error")
        }
    }

    fn decode_with_tag(bytes: &[u8], tag: &[u8], legacy_v1: bool) -> Result<Self, RecordError> {
        check_record_size(bytes)?;
        let mut reader = Reader::new(bytes);
        reader.tag(tag)?;
        let scope = if legacy_v1 {
            HostedScope::decode_v1(&mut reader)?
        } else {
            HostedScope::decode(&mut reader)?
        };
        let trusted_policy_publisher = reader.k()?;
        let grants = decode_grants(&mut reader)?;
        let transfer_choices = TransferChoices::decode(&mut reader)?;
        let selected_evidence = decode_evidence(&mut reader)?;
        let retention_terms = RetentionTerms {
            retention_ms: reader.u64()?,
            cancellation_export_ms: reader.u64()?,
        };
        let witness_roster_digest = reader.k()?;
        reader.finish()?;
        let preview = Self {
            scope,
            trusted_policy_publisher,
            requested_grants: grants,
            transfer_choices,
            selected_evidence,
            retention_terms,
            witness_roster_digest,
        };
        if preview.valid() {
            Ok(preview)
        } else {
            Err(invalid(0))
        }
    }

    /// Domain-separated digest of the exact canonical preview bytes.
    pub fn digest(&self) -> Result<[u8; 48], RecordError> {
        Ok(sha384(&self.encode_vec()?))
    }
}

fn decode_grants(reader: &mut Reader<'_>) -> Result<BTreeSet<HostedGrant>, RecordError> {
    let count = reader.count(8)?;
    if count == 0 || count > MAX_HOSTED_CHOICES {
        return Err(malformed(reader.pos().saturating_sub(4)));
    }
    let mut out = BTreeSet::new();
    let mut previous = 0_u64;
    for index in 0..count {
        let at = reader.pos();
        let code = reader.u64()?;
        if index != 0 && code <= previous {
            return Err(invalid(at));
        }
        previous = code;
        if !out.insert(HostedGrant::from_code(code, at)?) {
            return Err(invalid(at));
        }
    }
    Ok(out)
}

fn decode_evidence(reader: &mut Reader<'_>) -> Result<BTreeSet<EvidenceClass>, RecordError> {
    let count = reader.count(8)?;
    if count == 0 || count > MAX_HOSTED_CHOICES {
        return Err(malformed(reader.pos().saturating_sub(4)));
    }
    let mut out = BTreeSet::new();
    let mut previous = 0_u64;
    for index in 0..count {
        let at = reader.pos();
        let code = reader.u64()?;
        if index != 0 && code <= previous {
            return Err(invalid(at));
        }
        previous = code;
        if !out.insert(EvidenceClass::from_code(code, at)?) {
            return Err(invalid(at));
        }
    }
    Ok(out)
}

/// An exact active policy pin. Sync health is deliberately not part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostedPolicyPin {
    /// Stable policy identity shared by every epoch in the distribution chain.
    pub policy_id: [u8; 48],
    /// Policy epoch.
    pub epoch: u64,
    /// Canonical domain-separated policy digest.
    pub digest: [u8; 48],
}

/// Last observed synchronization result, independent of the active pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SyncHealth {
    /// No synchronization has completed or failed since enrollment.
    NeverSynced,
    /// The last synchronization completed.
    Synced,
    /// The last synchronization was unavailable or incomplete.
    Unavailable,
}

impl SyncHealth {
    const fn code(self) -> u64 {
        match self {
            Self::NeverSynced => 1,
            Self::Synced => 2,
            Self::Unavailable => 3,
        }
    }

    fn from_code(code: u64, at: usize) -> Result<Self, RecordError> {
        match code {
            1 => Ok(Self::NeverSynced),
            2 => Ok(Self::Synced),
            3 => Ok(Self::Unavailable),
            _ => Err(invalid(at)),
        }
    }

    /// Stable diagnostic name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::NeverSynced => "never-synced",
            Self::Synced => "synced",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Approved local enrollment pin and transfer gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEnrollmentPin {
    /// Exact preview approved by the user.
    pub preview: EnrollmentPreview,
    /// Digest of the canonical preview bytes.
    pub preview_digest: [u8; 48],
    /// Whether hosted transfers are currently enabled.
    pub sync_enabled: bool,
    /// Last verified active policy pin. Disabling sync never clears or mutates it.
    pub active_policy: Option<HostedPolicyPin>,
    /// Last synchronization outcome, reported separately from `active_policy`.
    pub last_sync: SyncHealth,
}

impl LocalEnrollmentPin {
    /// Approves `preview` after independently comparing `approved_digest` with
    /// the canonical digest. A mismatch installs nothing.
    pub fn approve(
        preview: EnrollmentPreview,
        approved_digest: [u8; 48],
    ) -> Result<Self, HostedEnrollmentError> {
        let digest = preview.digest()?;
        if digest != approved_digest {
            return Err(HostedEnrollmentError::ApprovalDigestMismatch);
        }
        Ok(Self {
            preview,
            preview_digest: digest,
            sync_enabled: true,
            active_policy: None,
            last_sync: SyncHealth::NeverSynced,
        })
    }

    /// Disables hosted transfers without deleting or relaxing the active policy pin.
    pub fn disable_sync(&mut self) {
        self.sync_enabled = false;
    }

    /// Re-enables transfers already approved in the pinned scope.
    pub fn enable_sync(&mut self) {
        self.sync_enabled = true;
    }

    /// Whether a transfer is currently permitted by both the pinned choice and sync gate.
    pub fn transfer_permitted(&self, kind: TransferKind) -> bool {
        self.sync_enabled && self.preview.transfer_choices.permits(kind)
    }

    /// Atomically records a new verified policy pin. This method never uses sync health
    /// as evidence and does not authorize a lower epoch or same-epoch divergence.
    pub fn activate_policy(&mut self, pin: HostedPolicyPin) -> Result<(), HostedEnrollmentError> {
        if let Some(active) = self.active_policy {
            if pin.policy_id != active.policy_id {
                return Err(HostedEnrollmentError::PolicyConflict);
            }
            if pin.epoch < active.epoch {
                return Err(HostedEnrollmentError::PolicyRollback);
            }
            if pin.epoch == active.epoch && pin.digest != active.digest {
                return Err(HostedEnrollmentError::PolicyConflict);
            }
        }
        self.active_policy = Some(pin);
        Ok(())
    }

    /// Records the latest sync outcome without touching the active policy pin.
    pub fn record_sync_health(&mut self, health: SyncHealth) {
        self.last_sync = health;
    }

    /// Encodes the complete local pin (v2, or preserves legacy v1 when `scope.target` is empty).
    pub fn encode_vec(&self) -> Result<Vec<u8>, RecordError> {
        let legacy_v1 = self.preview.scope.target.is_empty();
        if legacy_v1 && self.active_policy.is_some_and(|p| p.policy_id != [0; 48]) {
            return Err(invalid(0));
        }
        let mut out = Vec::new();
        out.extend_from_slice(if legacy_v1 { PIN_TAG_V1 } else { PIN_TAG });
        let preview = self.preview.encode_vec()?;
        put_b(&mut out, &preview)?;
        put_b(&mut out, &self.preview_digest)?;
        put_u64(&mut out, u64::from(self.sync_enabled));
        put_u64(&mut out, u64::from(self.active_policy.is_some()));
        if let Some(active) = self.active_policy {
            put_u64(&mut out, active.epoch);
            if !legacy_v1 {
                put_b(&mut out, &active.policy_id)?;
            }
            put_b(&mut out, &active.digest)?;
        }
        put_u64(&mut out, self.last_sync.code());
        Ok(out)
    }

    /// Decodes and validates a complete local pin (v2 or legacy pre-PR-#391 v1).
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.starts_with(PIN_TAG) {
            Self::decode_with_tag(bytes, PIN_TAG, false)
        } else if bytes.starts_with(PIN_TAG_V1) {
            Self::decode_with_tag(bytes, PIN_TAG_V1, true)
        } else {
            check_record_size(bytes)?;
            let mut reader = Reader::new(bytes);
            reader.tag(PIN_TAG)?;
            unreachable!("tag mismatch must return an error")
        }
    }

    fn decode_with_tag(bytes: &[u8], tag: &[u8], legacy_v1: bool) -> Result<Self, RecordError> {
        check_record_size(bytes)?;
        let mut reader = Reader::new(bytes);
        reader.tag(tag)?;
        let preview_span = reader.b()?;
        let preview_tag = if legacy_v1 {
            PREVIEW_TAG_V1
        } else {
            PREVIEW_TAG
        };
        let preview =
            EnrollmentPreview::decode_with_tag(preview_span.bytes, preview_tag, legacy_v1)?;
        let stored_digest = reader.k()?;
        let digest = if legacy_v1 {
            sha384(preview_span.bytes)
        } else {
            preview.digest().map_err(|_| malformed(0))?
        };
        if digest != stored_digest {
            return Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                reader.pos().saturating_sub(48),
            ));
        }
        let sync_enabled = match reader.u64()? {
            0 => false,
            1 => true,
            _ => return Err(invalid(reader.pos().saturating_sub(1))),
        };
        let has_policy = match reader.u64()? {
            0 => false,
            1 => true,
            _ => return Err(invalid(reader.pos().saturating_sub(1))),
        };
        let active_policy = if has_policy {
            let epoch = reader.u64()?;
            let policy_id = if legacy_v1 { [0; 48] } else { reader.k()? };
            let digest = reader.k()?;
            Some(HostedPolicyPin {
                policy_id,
                epoch,
                digest,
            })
        } else {
            None
        };
        let health_at = reader.pos();
        let last_sync = SyncHealth::from_code(reader.u64()?, health_at)?;
        reader.finish()?;
        Ok(Self {
            preview,
            preview_digest: stored_digest,
            sync_enabled,
            active_policy,
            last_sync,
        })
    }
}

/// Exact hosted enrollment failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedEnrollmentError {
    /// Canonical record decoding failed.
    Record(RecordError),
    /// Structurally valid input violates a semantic bound.
    MalformedInput(&'static str),
    /// Approval did not repeat the exact preview digest.
    ApprovalDigestMismatch,
    /// A policy activation attempted to move backward.
    PolicyRollback,
    /// A policy activation attempted to replace an epoch with different bytes.
    PolicyConflict,
}

impl HostedEnrollmentError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Record(error) => error.kind.code(),
            Self::MalformedInput(_) => "ERR_HOSTED_ENROLLMENT_MALFORMED",
            Self::ApprovalDigestMismatch => "ERR_HOSTED_ENROLLMENT_APPROVAL_MISMATCH",
            Self::PolicyRollback => "ERR_HOSTED_POLICY_ROLLBACK",
            Self::PolicyConflict => "ERR_HOSTED_POLICY_CONFLICT",
        }
    }
}

impl fmt::Display for HostedEnrollmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(error) => write!(f, "{error}"),
            Self::MalformedInput(what) => write!(f, "{} in {what}", self.code()),
            Self::ApprovalDigestMismatch | Self::PolicyRollback | Self::PolicyConflict => {
                write!(f, "{}", self.code())
            }
        }
    }
}

impl std::error::Error for HostedEnrollmentError {}

impl From<RecordError> for HostedEnrollmentError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

#[cfg(test)]
mod tests;
