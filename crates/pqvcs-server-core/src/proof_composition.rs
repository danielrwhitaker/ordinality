//! Proof-result composition over independently validated capsule sections.
//!
//! The section verifiers in this crate each prove one aspect of a proof
//! capsule.  This module is deliberately not another section decoder: it
//! consumes their validated outputs (or other implementations of
//! [`ValidatedProofSection`]), pins those outputs to one subject and combines
//! their orthogonal assurance dimensions.  Absent dependent evidence is a
//! first-class incomplete result and is never represented as an affirmative
//! verification.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::capsule::{Manifest, SubjectKind};
use crate::cold_trust::VerifiedColdTrust;
use crate::manifest_subject_replay::ReplayedSubject;
use crate::native_role_paths::{NativeHeadRole, VerifiedNativeRolePaths};
use crate::note_time::VerifiedNoteTime;
use crate::object_role_closure::VerifiedObjectClosure;
use crate::proof_preimage::{OccurrenceKey, PreimageForm};
use crate::publication_roles::VerifiedPublicationRoles;
use crate::rec_codec::{HashAlg, TypedId};
use crate::strict_heads::VerifiedStrictHeads;
use crate::suffix_preimages::VerifiedHistory;
use crate::time::TimeIntervalMs;
use crate::verify::{
    ApprovalAssurance, AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound,
    OrderStatus, RedactionStatus, StrictWitnessStatus, TimeTier, VerifierFlag, VerifierStatus,
    WitnessQuorumStatus,
};

pub use pqvcs_wire::proof_composition::{ProofDependency, ProofSection};

/// A typed subject and registry pin.  The repository-log and journal-log IDs
/// are external scope pins supplied with the proof request; the remaining
/// fields are normally copied exactly from the validated capsule manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofSubjectPin {
    /// Land or artifact subject kind.
    pub kind: SubjectKind,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository (land) or owner repository (artifact).
    pub repo: [u8; 16],
    /// Authority journal log.
    pub journal_log: [u8; 16],
    /// Native repository/artifact target log.
    pub target_log: [u8; 16],
    /// Entry (land) or statement (artifact) typed identifier.
    pub subject: TypedId,
    /// Result tree (land) or artifact object typed identifier.
    pub result: TypedId,
    /// Journal sequence of the projected subject.
    pub seq: u64,
    /// Native target-log index of the projected subject.
    pub index: u64,
    /// Exact CAS-object registry declared by the manifest.
    pub objects: BTreeSet<TypedId>,
    /// Exact statement registry declared by the manifest.
    pub statements: BTreeSet<TypedId>,
}

impl ProofSubjectPin {
    /// Copies a validated manifest into a composition pin, adding the two log
    /// scope pins that are not carried by the capsule itself.
    ///
    /// The manifest decoder has already accepted only native `sha384`/`sha512`
    /// identifiers of the correct width; malformed manually constructed inputs
    /// are rejected here rather than silently reinterpreted.
    pub fn from_manifest(
        manifest: &Manifest,
        journal_log: [u8; 16],
        target_log: [u8; 16],
    ) -> Result<Self, ProofCompositionError> {
        Ok(Self {
            kind: manifest.subject_kind,
            domain: manifest.domain,
            repo: manifest.repo,
            journal_log,
            target_log,
            subject: typed_id(&manifest.subject)?,
            result: typed_id(&manifest.result)?,
            seq: manifest.seq,
            index: manifest.index,
            objects: manifest
                .objects
                .iter()
                .map(typed_id)
                .collect::<Result<_, _>>()?,
            statements: manifest
                .statements
                .iter()
                .map(typed_id)
                .collect::<Result<_, _>>()?,
        })
    }
}

fn typed_id(id: &crate::capsule::Id) -> Result<TypedId, ProofCompositionError> {
    let alg = if id.0 == HashAlg::Sha384.name() {
        HashAlg::Sha384
    } else if id.0 == HashAlg::Sha512.name() {
        HashAlg::Sha512
    } else {
        return Err(ProofCompositionError::new(
            ProofCompositionErrorKind::InvalidValue,
            "manifest.id.alg",
            None,
        ));
    };
    if id.1.len() != alg.width() {
        return Err(ProofCompositionError::new(
            ProofCompositionErrorKind::InvalidValue,
            "manifest.id.digest",
            None,
        ));
    }
    Ok(TypedId {
        alg,
        digest: id.1.clone(),
    })
}

/// Assurance the caller requires before [`ProofComposition::affirmative`] may
/// return true.  These flags do not make evidence optional for section
/// validation; they control how missing optional assurance is surfaced in the
/// composed result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofCompositionRequirements {
    /// Require satisfied strict-head witness evidence.
    pub strict_witnesses: bool,
    /// Require fresh observation evidence for a live admission decision.
    pub freshness: bool,
    /// Require operator-bounded signed time.
    pub operator_time: bool,
}

impl ProofCompositionRequirements {
    /// Requirements for structural proof verification without live freshness.
    pub const fn structural() -> Self {
        Self {
            strict_witnesses: false,
            freshness: false,
            operator_time: false,
        }
    }

    /// Requirements for a live admission decision.
    pub const fn live_admission(strict_witnesses: bool) -> Self {
        Self {
            strict_witnesses,
            freshness: true,
            operator_time: true,
        }
    }
}

/// Orthogonal facts observed outside the capsule sections.  They remain
/// independent dimensions in the composed status rather than being collapsed
/// into one boolean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofCompositionObservations {
    /// Approval assurance supplied by the approval-basis verifier.
    pub approval_assurance: ApprovalAssurance,
    /// Legacy-binding state for this evaluation.
    pub legacy_unbound: LegacyUnbound,
    /// Additional verifier flags not derivable from section composition.
    pub flags: BTreeSet<VerifierFlag>,
    /// Whether this is a historical replay rather than a live admission.
    pub historical_replay: bool,
}

impl Default for ProofCompositionObservations {
    fn default() -> Self {
        Self {
            approval_assurance: ApprovalAssurance::Unknown,
            legacy_unbound: LegacyUnbound::NotLegacy,
            flags: BTreeSet::new(),
            historical_replay: false,
        }
    }
}

/// Read-only view exposed by one independently validated section family.
///
/// Implementations for the concrete verifier outputs are provided by this
/// module.  Tests and integration adapters can implement the trait for other
/// validated representations, but implementors must expose only facts whose
/// section-level validation has already succeeded.
pub trait ValidatedProofSection: fmt::Debug {
    /// Section family represented by this validation output.
    fn section(&self) -> ProofSection;

    /// Authority domain named by this output, when it has one.
    fn domain(&self) -> Option<[u8; 16]> {
        None
    }

    /// Authority journal log named by this output, when it has one.
    fn journal_log(&self) -> Option<[u8; 16]> {
        None
    }

    /// Native target log named by this output, when it has one.
    fn target_log(&self) -> Option<[u8; 16]> {
        None
    }

    /// Native digest of the exact section-3/4 or section-8 capsule bytes used
    /// by stage-dependent validation, when exposed by the verifier.
    fn capsule_binding(&self) -> Option<TypedId> {
        None
    }

    /// Whether the validation output is for exactly this subject.  A false
    /// value is a scope mismatch, not missing evidence.
    fn subject_matches(&self, _pin: &ProofSubjectPin) -> bool {
        true
    }

    /// Whether the exact projected-entry occurrence for `pin` is present in
    /// this output's dependency census.
    fn subject_occurrence_present(&self, _pin: &ProofSubjectPin) -> bool {
        false
    }

    /// Whether registry-like facts exposed by this output exactly match the
    /// subject pin.
    fn registry_matches(&self, _pin: &ProofSubjectPin) -> bool {
        true
    }

    /// First and last journal sequence covered by contiguous history.
    fn journal_coverage(&self) -> Option<(u64, u64)> {
        None
    }

    /// Note/time witness quorum state.
    fn witness_quorum(&self) -> Option<WitnessQuorumStatus> {
        None
    }

    /// Note/time freshness state.
    fn freshness(&self) -> Option<FreshnessStatus> {
        None
    }

    /// Note/time tier.
    fn time_tier(&self) -> Option<TimeTier> {
        None
    }

    /// Number of time references selected but lacking their exact blob.
    fn missing_time_ref_count(&self) -> usize {
        0
    }

    /// Covering note digest used by note/time validation.
    fn note_covering_digest(&self) -> Option<[u8; 32]> {
        None
    }

    /// Covering note digest verified through publication coverage.
    fn publication_covering_digest(&self) -> Option<[u8; 32]> {
        None
    }

    /// Covering publication-log size, if exposed.
    fn publication_covering_size(&self) -> Option<u64> {
        None
    }

    /// Maximum journal cut covered by publication evidence, if exposed.
    fn publication_max_cut(&self) -> Option<u64> {
        None
    }

    /// Signed-time interval carried by exactly one relied-on time blob.  When
    /// a validation output has several distinct intervals this returns `None`
    /// rather than guessing which one applies to the subject.
    fn time_interval(&self) -> Option<TimeIntervalMs> {
        None
    }

    /// Exact native checkpoint payload used in `role`, when exposed.  This
    /// lets composition pin strict witnesses to the native heads they witness
    /// without decoding either section again.
    fn native_head_payload(&self, _role: NativeHeadRole) -> Option<TypedId> {
        None
    }

    /// Exact set of native checkpoint payload identities bound into this
    /// output.  Native-role validation returns every verified head; publication
    /// validation returns every head whose publication coverage was verified.
    fn native_head_payload_set(&self) -> Option<BTreeSet<TypedId>> {
        None
    }

    /// Strict-head witness state exposed by section 11 validation.
    fn strict_witness(&self) -> Option<StrictWitnessStatus> {
        None
    }

    /// Number of unsatisfied strict-head needs retained by validation.
    fn strict_unsatisfied_count(&self) -> usize {
        0
    }

    /// Number of raw objects in a validated object closure.
    fn raw_object_count(&self) -> usize {
        0
    }

    /// Number of verified redaction markers in a validated object closure.
    fn redacted_object_count(&self) -> usize {
        0
    }
}

impl ValidatedProofSection for ReplayedSubject {
    fn section(&self) -> ProofSection {
        ProofSection::SubjectReplay
    }

    fn domain(&self) -> Option<[u8; 16]> {
        Some(self.journal_event.domain)
    }

    fn journal_log(&self) -> Option<[u8; 16]> {
        Some(self.envelope.journal)
    }

    fn subject_matches(&self, pin: &ProofSubjectPin) -> bool {
        let carrier_kind_matches = match pin.kind {
            SubjectKind::Land => {
                self.carrier == crate::projected_carrier::CarrierKind::Repo
                    && self.receipt_envelope.is_some()
            }
            SubjectKind::Artifact => {
                self.carrier == crate::projected_carrier::CarrierKind::Flog
                    && self.artifact_object.is_some()
            }
        };
        let result_matches = match pin.kind {
            SubjectKind::Artifact => self.artifact_object.as_ref() == Some(&pin.result),
            SubjectKind::Land => self.land_result.as_ref() == Some(&pin.result),
        };
        self.kind == pin.kind
            && carrier_kind_matches
            && result_matches
            && self.journal_event.seq == pin.seq
            && self.journal_event.domain == pin.domain
            && self.envelope.repo == pin.repo
            && self.envelope.index == pin.index
    }
}

impl ValidatedProofSection for VerifiedNativeRolePaths {
    fn section(&self) -> ProofSection {
        ProofSection::NativeRolePaths
    }

    fn domain(&self) -> Option<[u8; 16]> {
        Some(self.target_cover.checkpoint.domain)
    }

    fn journal_log(&self) -> Option<[u8; 16]> {
        Some(self.journal_cover.checkpoint.log)
    }

    fn target_log(&self) -> Option<[u8; 16]> {
        Some(self.target_cover.checkpoint.log)
    }

    fn capsule_binding(&self) -> Option<TypedId> {
        Some(self.capsule_binding.clone())
    }

    fn native_head_payload(&self, role: NativeHeadRole) -> Option<TypedId> {
        match role {
            NativeHeadRole::PriorTarget => self
                .prior_target
                .as_ref()
                .map(|head| head.payload_id.clone()),
            NativeHeadRole::TargetCover => Some(self.target_cover.payload_id.clone()),
            NativeHeadRole::TargetAnchor => Some(self.target_anchor.payload_id.clone()),
            NativeHeadRole::JournalCover => Some(self.journal_cover.payload_id.clone()),
            NativeHeadRole::JournalAnchor => Some(self.journal_anchor.payload_id.clone()),
            NativeHeadRole::Historical => None,
            NativeHeadRole::PriorJournal => self
                .prior_journal
                .as_ref()
                .map(|head| head.payload_id.clone()),
        }
    }

    fn native_head_payload_set(&self) -> Option<BTreeSet<TypedId>> {
        let mut payloads = BTreeSet::new();
        payloads.insert(self.target_cover.payload_id.clone());
        payloads.insert(self.target_anchor.payload_id.clone());
        payloads.insert(self.journal_cover.payload_id.clone());
        payloads.insert(self.journal_anchor.payload_id.clone());
        if let Some(head) = &self.prior_target {
            payloads.insert(head.payload_id.clone());
        }
        if let Some(head) = &self.prior_journal {
            payloads.insert(head.payload_id.clone());
        }
        payloads.extend(
            self.historical_heads
                .iter()
                .map(|head| head.payload_id.clone()),
        );
        Some(payloads)
    }
}

impl ValidatedProofSection for VerifiedHistory {
    fn section(&self) -> ProofSection {
        ProofSection::History
    }

    fn subject_occurrence_present(&self, pin: &ProofSubjectPin) -> bool {
        let occurrence = OccurrenceKey {
            seq: pin.seq,
            form: PreimageForm::ProjectedEntry,
            subject: pin.subject.clone(),
        };
        self.census
            .projected_entries
            .iter()
            .any(|key| *key == occurrence)
    }

    fn registry_matches(&self, pin: &ProofSubjectPin) -> bool {
        self.census.statements == pin.statements
    }

    fn journal_coverage(&self) -> Option<(u64, u64)> {
        Some((self.first_seq, self.last_seq))
    }
}

impl ValidatedProofSection for VerifiedColdTrust {
    fn section(&self) -> ProofSection {
        ProofSection::ColdTrust
    }

    fn domain(&self) -> Option<[u8; 16]> {
        Some(self.bootstrap.genesis.event.domain)
    }

    fn journal_log(&self) -> Option<[u8; 16]> {
        self.bootstrap
            .genesis
            .body()
            .ok()
            .map(|body| body.journal_log)
    }
}

impl ValidatedProofSection for VerifiedNoteTime {
    fn section(&self) -> ProofSection {
        ProofSection::NoteTime
    }

    fn capsule_binding(&self) -> Option<TypedId> {
        Some(self.capsule_binding.clone())
    }

    fn witness_quorum(&self) -> Option<WitnessQuorumStatus> {
        Some(self.witness_quorum)
    }

    fn freshness(&self) -> Option<FreshnessStatus> {
        Some(self.freshness)
    }

    fn time_tier(&self) -> Option<TimeTier> {
        Some(self.time_tier)
    }

    fn time_interval(&self) -> Option<TimeIntervalMs> {
        if self.time_materials.len() == 1 {
            self.time_materials
                .first()
                .map(|material| material.interval)
        } else {
            None
        }
    }

    fn missing_time_ref_count(&self) -> usize {
        self.missing_time_refs.len()
    }

    fn note_covering_digest(&self) -> Option<[u8; 32]> {
        Some(self.covering_note.note.digest32)
    }
}

impl ValidatedProofSection for VerifiedPublicationRoles {
    fn section(&self) -> ProofSection {
        ProofSection::PublicationRoles
    }

    fn publication_covering_digest(&self) -> Option<[u8; 32]> {
        Some(self.covering_note_digest)
    }

    fn publication_covering_size(&self) -> Option<u64> {
        Some(self.covering_size)
    }

    fn publication_max_cut(&self) -> Option<u64> {
        self.max_cut
    }

    fn native_head_payload_set(&self) -> Option<BTreeSet<TypedId>> {
        Some(self.native_head_payloads.clone())
    }
}

impl ValidatedProofSection for VerifiedStrictHeads {
    fn section(&self) -> ProofSection {
        ProofSection::StrictHeads
    }

    fn capsule_binding(&self) -> Option<TypedId> {
        self.capsule_binding.clone()
    }

    fn strict_witness(&self) -> Option<StrictWitnessStatus> {
        Some(self.status)
    }

    fn native_head_payload(&self, role: NativeHeadRole) -> Option<TypedId> {
        if role == NativeHeadRole::Historical {
            return None;
        }
        self.heads
            .iter()
            .find(|head| head.role == role)
            .map(|head| head.payload.clone())
    }

    fn strict_unsatisfied_count(&self) -> usize {
        self.unsatisfied.len()
    }
}

impl ValidatedProofSection for VerifiedObjectClosure {
    fn section(&self) -> ProofSection {
        ProofSection::ObjectClosure
    }

    fn registry_matches(&self, pin: &ProofSubjectPin) -> bool {
        self.objects
            .iter()
            .map(|object| object.original.clone())
            .collect::<BTreeSet<_>>()
            == pin.objects
    }

    fn raw_object_count(&self) -> usize {
        self.raw_count
    }

    fn redacted_object_count(&self) -> usize {
        self.redacted_count
    }
}

/// Composition error category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProofCompositionErrorKind {
    /// The same section family was supplied more than once.
    DuplicateSection,
    /// Facts from two validated outputs belong to different scopes or
    /// capsules.
    ScopeMismatch,
    /// A validated output exposed internally inconsistent summary facts.
    InvalidValue,
}

/// Stable machine-readable composition failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofCompositionError {
    /// Error category.
    pub kind: ProofCompositionErrorKind,
    /// Stable field or cross-reference label.
    pub field: &'static str,
    /// Section family responsible for the conflicting fact, when known.
    pub section: Option<ProofSection>,
}

impl ProofCompositionError {
    fn new(
        kind: ProofCompositionErrorKind,
        field: &'static str,
        section: Option<ProofSection>,
    ) -> Self {
        Self {
            kind,
            field,
            section,
        }
    }
}

impl fmt::Display for ProofCompositionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.section {
            Some(section) => write!(
                f,
                "proof composition {:?} at {} ({section})",
                self.kind, self.field
            ),
            None => write!(f, "proof composition {:?} at {}", self.kind, self.field),
        }
    }
}

impl Error for ProofCompositionError {}

/// Whether every dependent evidence input needed for a complete result was
/// present.  This is deliberately separate from the orthogonal assurance
/// dimensions in [`VerifierStatus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProofCompletion {
    /// All required dependent evidence was present and cross-pinned.
    Complete,
    /// One or more dependencies are absent.  This is never an affirmative
    /// result even when all present sections are internally valid.
    Incomplete,
}

/// Inputs to proof-result composition.
pub struct ProofCompositionInput<'a> {
    /// Exact subject and registry pin.
    pub subject: &'a ProofSubjectPin,
    /// Independently validated section outputs.
    pub sections: &'a [&'a dyn ValidatedProofSection],
    /// Caller-selected assurance requirements.
    pub requirements: ProofCompositionRequirements,
    /// Orthogonal facts observed outside the capsule.
    pub observations: ProofCompositionObservations,
}

impl fmt::Debug for ProofCompositionInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProofCompositionInput")
            .field("subject", self.subject)
            .field("section_count", &self.sections.len())
            .field("requirements", &self.requirements)
            .field("observations", &self.observations)
            .finish()
    }
}

/// Composed proof result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofComposition {
    /// Complete/incomplete dependency outcome.
    pub completion: ProofCompletion,
    /// Exact absent dependencies.  Empty only for a complete result.
    pub missing_dependencies: BTreeSet<ProofDependency>,
    /// The pinned subject actually composed.
    pub subject: ProofSubjectPin,
    /// Orthogonal verifier dimensions, preserved rather than collapsed.
    pub status: VerifierStatus,
    /// Journal coverage reported by contiguous history.
    pub journal_coverage: Option<(u64, u64)>,
    /// Publication-log covering size, when publication evidence is present.
    pub publication_covering_size: Option<u64>,
    /// Maximum journal cut covered by publication evidence.
    pub publication_max_cut: Option<u64>,
    /// Requirements used for affirmative evaluation.
    pub requirements: ProofCompositionRequirements,
}

impl ProofComposition {
    /// Whether this result is an affirmative green verification under the
    /// caller's stated requirements.  Incomplete evidence always returns
    /// false, even when every present section was valid.
    pub fn affirmative(&self) -> bool {
        if self.completion != ProofCompletion::Complete
            || !self.missing_dependencies.is_empty()
            || !self.status.core_checks_passed()
        {
            return false;
        }
        let witness_ok = matches!(
            self.status.witness_quorum,
            WitnessQuorumStatus::Met { .. } | WitnessQuorumStatus::NotRequired
        );
        let strict_ok = !self.requirements.strict_witnesses
            || self.status.strict_witness == StrictWitnessStatus::Verified;
        let freshness_ok = if self.requirements.freshness {
            self.status.freshness == FreshnessStatus::Fresh
        } else {
            true
        };
        let time_ok = !self.requirements.operator_time
            || self.status.time_tier == TimeTier::OperatorBoundedTime;
        witness_ok && strict_ok && freshness_ok && time_ok
    }
}

fn scope_error(field: &'static str, section: ProofSection) -> ProofCompositionError {
    ProofCompositionError::new(
        ProofCompositionErrorKind::ScopeMismatch,
        field,
        Some(section),
    )
}

fn redaction_from_counts(raw: usize, redacted: usize) -> RedactionStatus {
    if redacted == 0 {
        RedactionStatus::NotRedacted
    } else if raw == 0 {
        RedactionStatus::Redacted
    } else {
        RedactionStatus::PartiallyRedacted
    }
}

/// Composes independently validated proof sections into one result.
///
/// Missing required sections and missing dependent assurance produce
/// [`ProofCompletion::Incomplete`], not success and not a hard refusal.  A
/// contradiction between two validated outputs remains a hard scope error
/// because it means the caller mixed outputs from different subjects or
/// capsules.
pub fn compose_proof(
    input: &ProofCompositionInput<'_>,
) -> Result<ProofComposition, ProofCompositionError> {
    let pin = input.subject;
    let mut sections: BTreeMap<ProofSection, &dyn ValidatedProofSection> = BTreeMap::new();
    for section in input.sections {
        let kind = section.section();
        if !section.subject_matches(pin) {
            return Err(scope_error("subject-pin", kind));
        }
        if let Some(domain) = section.domain() {
            if domain != pin.domain {
                return Err(scope_error("domain", kind));
            }
        }
        if let Some(journal) = section.journal_log() {
            if journal != pin.journal_log {
                return Err(scope_error("journal-log", kind));
            }
        }
        if let Some(target) = section.target_log() {
            if target != pin.target_log {
                return Err(scope_error("target-log", kind));
            }
        }
        if !section.registry_matches(pin) {
            return Err(scope_error("subject-registry", kind));
        }
        if sections.insert(kind, *section).is_some() {
            return Err(ProofCompositionError::new(
                ProofCompositionErrorKind::DuplicateSection,
                "sections",
                Some(kind),
            ));
        }
    }

    let native = sections.get(&ProofSection::NativeRolePaths).copied();
    let note = sections.get(&ProofSection::NoteTime).copied();
    let history = sections.get(&ProofSection::History).copied();
    let publication = sections.get(&ProofSection::PublicationRoles).copied();
    let strict = sections.get(&ProofSection::StrictHeads).copied();
    let objects = sections.get(&ProofSection::ObjectClosure).copied();

    if let (Some(native), Some(note)) = (native, note) {
        match (native.capsule_binding(), note.capsule_binding()) {
            (Some(native_binding), Some(note_binding)) if native_binding != note_binding => {
                return Err(scope_error("capsule-binding", ProofSection::NoteTime));
            }
            _ => {}
        }
    }
    if let (Some(note), Some(publication)) = (note, publication) {
        match (
            note.note_covering_digest(),
            publication.publication_covering_digest(),
        ) {
            (Some(note_digest), Some(publication_digest)) if note_digest != publication_digest => {
                return Err(scope_error(
                    "publication.covering-note",
                    ProofSection::PublicationRoles,
                ));
            }
            (Some(_), None) => {
                return Err(ProofCompositionError::new(
                    ProofCompositionErrorKind::InvalidValue,
                    "publication.covering-note",
                    Some(ProofSection::PublicationRoles),
                ));
            }
            _ => {}
        }
    }

    if let (Some(native), Some(publication)) = (native, publication) {
        match (
            native.native_head_payload_set(),
            publication.native_head_payload_set(),
        ) {
            (Some(required_heads), Some(covered_heads)) if required_heads != covered_heads => {
                return Err(scope_error(
                    "publication.native-heads",
                    ProofSection::PublicationRoles,
                ));
            }
            (Some(_), None) => {
                return Err(ProofCompositionError::new(
                    ProofCompositionErrorKind::InvalidValue,
                    "publication.native-heads",
                    Some(ProofSection::PublicationRoles),
                ));
            }
            _ => {}
        }
    }

    if let (Some(native), Some(strict)) = (native, strict) {
        let strict_needs_binding =
            strict.strict_witness() != Some(StrictWitnessStatus::NotRequired);
        match (native.capsule_binding(), strict.capsule_binding()) {
            (Some(native_binding), Some(strict_binding)) if native_binding != strict_binding => {
                return Err(scope_error(
                    "strict.capsule-binding",
                    ProofSection::StrictHeads,
                ));
            }
            (Some(_), None) if strict_needs_binding => {
                return Err(ProofCompositionError::new(
                    ProofCompositionErrorKind::InvalidValue,
                    "strict.capsule-binding",
                    Some(ProofSection::StrictHeads),
                ));
            }
            _ => {}
        }
        for role in [
            NativeHeadRole::PriorTarget,
            NativeHeadRole::TargetCover,
            NativeHeadRole::TargetAnchor,
            NativeHeadRole::JournalCover,
            NativeHeadRole::JournalAnchor,
            NativeHeadRole::PriorJournal,
        ] {
            if let (Some(native_payload), Some(strict_payload)) = (
                native.native_head_payload(role),
                strict.native_head_payload(role),
            ) {
                if native_payload != strict_payload {
                    return Err(scope_error("strict.native-head", ProofSection::StrictHeads));
                }
            }
        }
    }

    let mut required = vec![
        ProofSection::SubjectReplay,
        ProofSection::NativeRolePaths,
        ProofSection::History,
        ProofSection::ColdTrust,
        ProofSection::NoteTime,
        ProofSection::PublicationRoles,
        ProofSection::ObjectClosure,
    ];
    if input.requirements.strict_witnesses {
        required.push(ProofSection::StrictHeads);
    }
    let mut missing = BTreeSet::new();
    for dependency in required {
        if !sections.contains_key(&dependency) {
            missing.insert(ProofDependency::Section(dependency));
        }
    }

    let journal_coverage = history.and_then(ValidatedProofSection::journal_coverage);
    if let Some(history) = history {
        if !history.subject_occurrence_present(pin) {
            missing.insert(ProofDependency::SubjectHistory);
        }
        if let Some((first, last)) = journal_coverage {
            if first > last {
                return Err(ProofCompositionError::new(
                    ProofCompositionErrorKind::InvalidValue,
                    "history.coverage",
                    Some(ProofSection::History),
                ));
            }
            if pin.seq < first || pin.seq > last {
                missing.insert(ProofDependency::SubjectHistory);
            }
        }
    }

    let mut witness = WitnessQuorumStatus::Unknown;
    let mut freshness = FreshnessStatus::Unknown;
    let mut time_tier = TimeTier::Unknown;
    let mut time_interval_ms = None;
    if let Some(note) = note {
        if note.missing_time_ref_count() != 0 {
            missing.insert(ProofDependency::TimeMaterial);
        }
        if let Some(status) = note.witness_quorum() {
            witness = status;
            if status == WitnessQuorumStatus::Unknown {
                missing.insert(ProofDependency::WitnessQuorum);
            }
        } else {
            missing.insert(ProofDependency::WitnessQuorum);
        }
        if let Some(status) = note.freshness() {
            freshness = if input.observations.historical_replay {
                FreshnessStatus::NotEvaluated
            } else {
                status
            };
            if input.requirements.freshness
                && matches!(
                    freshness,
                    FreshnessStatus::Unknown | FreshnessStatus::NotEvaluated
                )
            {
                missing.insert(ProofDependency::FreshnessEvidence);
            }
        } else if input.requirements.freshness {
            missing.insert(ProofDependency::FreshnessEvidence);
        }
        time_interval_ms = note.time_interval();
        if let Some(tier) = note.time_tier() {
            time_tier = tier;
            if input.requirements.operator_time && tier == TimeTier::Unknown {
                missing.insert(ProofDependency::TimeEvidence);
            }
        } else if input.requirements.operator_time {
            missing.insert(ProofDependency::TimeEvidence);
        }
    }

    let mut strict_status = StrictWitnessStatus::NotRequired;
    if let Some(strict) = strict {
        if let Some(status) = strict.strict_witness() {
            strict_status = status;
            if input.requirements.strict_witnesses
                && (strict.strict_unsatisfied_count() != 0
                    || matches!(
                        status,
                        StrictWitnessStatus::Missing | StrictWitnessStatus::NotRequired
                    ))
            {
                missing.insert(ProofDependency::StrictWitness);
            }
        } else if input.requirements.strict_witnesses {
            missing.insert(ProofDependency::StrictWitness);
        }
    } else if input.requirements.strict_witnesses {
        strict_status = StrictWitnessStatus::Missing;
    }

    let redaction = if let Some(objects) = objects {
        redaction_from_counts(objects.raw_object_count(), objects.redacted_object_count())
    } else {
        RedactionStatus::Unknown
    };

    let core_sections_present = [
        ProofSection::SubjectReplay,
        ProofSection::NativeRolePaths,
        ProofSection::History,
        ProofSection::ColdTrust,
        ProofSection::NoteTime,
        ProofSection::PublicationRoles,
        ProofSection::ObjectClosure,
    ]
    .iter()
    .all(|section| sections.contains_key(section));
    let integrity = if core_sections_present {
        IntegrityStatus::Passed
    } else {
        IntegrityStatus::NotChecked
    };
    let order = if core_sections_present {
        OrderStatus::Ordered
    } else {
        OrderStatus::NotChecked
    };
    let authorization = if core_sections_present {
        AuthorizationStatus::Authorized
    } else {
        AuthorizationStatus::NotChecked
    };

    let status = VerifierStatus {
        integrity,
        order,
        authorization,
        witness_quorum: witness,
        strict_witness: strict_status,
        freshness,
        time_tier,
        time_interval_ms,
        approval_assurance: input.observations.approval_assurance,
        legacy_unbound: input.observations.legacy_unbound,
        redaction_status: redaction,
        flags: input.observations.flags.clone(),
    };

    let completion = if missing.is_empty() {
        ProofCompletion::Complete
    } else {
        ProofCompletion::Incomplete
    };
    Ok(ProofComposition {
        completion,
        missing_dependencies: missing,
        subject: pin.clone(),
        status,
        journal_coverage,
        publication_covering_size: publication
            .and_then(ValidatedProofSection::publication_covering_size),
        publication_max_cut: publication.and_then(ValidatedProofSection::publication_max_cut),
        requirements: input.requirements,
    })
}

#[cfg(test)]
mod tests;
