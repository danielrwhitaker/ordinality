//! Portable proof-composition section and dependency labels.

use std::fmt;

/// One independently validated proof-section family consumed by composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProofSection {
    /// Sections 1/2: replayed subject and receipt/artifact binding.
    SubjectReplay,
    /// Sections 3/4: native inclusion and covering proof.
    NativeRolePaths,
    /// Sections 5/6: contiguous journal suffix and exact preimages.
    History,
    /// Section 7: cold trust, certificates and repository bindings.
    ColdTrust,
    /// Section 8: witness notes and time material.
    NoteTime,
    /// Sections 9/10: publication roles and coverage.
    PublicationRoles,
    /// Section 11: strict-mode heads.
    StrictHeads,
    /// Section 12: object-role closure.
    ObjectClosure,
}

impl ProofSection {
    /// Stable machine-readable section name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SubjectReplay => "subject-replay",
            Self::NativeRolePaths => "native-role-paths",
            Self::History => "history",
            Self::ColdTrust => "cold-trust",
            Self::NoteTime => "note-time",
            Self::PublicationRoles => "publication-roles",
            Self::StrictHeads => "strict-heads",
            Self::ObjectClosure => "object-closure",
        }
    }
}

impl fmt::Display for ProofSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A dependent piece of evidence needed before a proof can be affirmative.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProofDependency {
    /// An entire validated section family is absent.
    Section(ProofSection),
    /// The exact projected subject occurrence is absent from the validated
    /// contiguous history census.
    SubjectHistory,
    /// A time reference selected by the proof lacks its time-material blob.
    TimeMaterial,
    /// Independent witness evidence is absent or inconclusive.
    WitnessQuorum,
    /// Freshness evidence required by the caller is absent.
    FreshnessEvidence,
    /// Strict-head witness evidence required by the caller is absent.
    StrictWitness,
    /// Time evidence required by the caller is absent.
    TimeEvidence,
}

impl ProofDependency {
    /// Stable machine-readable dependency name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Section(section) => section.as_str(),
            Self::SubjectHistory => "subject-history",
            Self::TimeMaterial => "time-material",
            Self::WitnessQuorum => "witness-quorum",
            Self::FreshnessEvidence => "freshness-evidence",
            Self::StrictWitness => "strict-witness",
            Self::TimeEvidence => "time-evidence",
        }
    }
}
