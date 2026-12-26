//! Shared proof verification and witness evidence enums used across wire and
//! server crates without depending on `pqvcs-wire-proofs`.

/// A signature-verification refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureVerificationRefusal {
    /// The verifier does not implement this algorithm.
    UnsupportedAlgorithm,
    /// The key or signature encoding is malformed.
    Malformed,
    /// The signature does not verify.
    Invalid,
}

/// Evidence entry kinds in the candidate descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceKind {
    /// Independently trusted anchor evidence.
    Anchor,
    /// One authenticated policy release.
    PolicyChain,
    /// One roster transition package.
    Transition,
    /// One canonical roster.
    Roster,
    /// Canonical hosted-witness request.
    Request,
    /// Canonical hosted-witness receipt.
    Receipt,
    /// Native signed publication checkpoint/note evidence.
    Checkpoint,
    /// Strict native-head evidence item.
    StrictItem,
    /// Exact prior receipt chain-link evidence.
    ChainLink,
    /// Exact Git publication mapping/receipt evidence.
    GitMapping,
    /// Exact live-check/publication freshness evidence.
    LiveCheck,
}

impl EvidenceKind {
    /// Decodes a stable numeric kind into an [`EvidenceKind`].
    pub const fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Anchor),
            2 => Some(Self::PolicyChain),
            3 => Some(Self::Transition),
            4 => Some(Self::Roster),
            5 => Some(Self::Request),
            6 => Some(Self::Receipt),
            7 => Some(Self::Checkpoint),
            8 => Some(Self::StrictItem),
            9 => Some(Self::ChainLink),
            10 => Some(Self::GitMapping),
            11 => Some(Self::LiveCheck),
            _ => None,
        }
    }

    /// Stable numeric kind.
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::Anchor => 1,
            Self::PolicyChain => 2,
            Self::Transition => 3,
            Self::Roster => 4,
            Self::Request => 5,
            Self::Receipt => 6,
            Self::Checkpoint => 7,
            Self::StrictItem => 8,
            Self::ChainLink => 9,
            Self::GitMapping => 10,
            Self::LiveCheck => 11,
        }
    }
}
