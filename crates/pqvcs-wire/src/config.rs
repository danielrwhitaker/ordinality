//! Signature profile types shared by wire codecs and server configuration.

use std::collections::BTreeSet;

use crate::error::{DomainError, RefusalReason};

/// A signature policy profile accepted by an authority domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Profile {
    /// Composite ML-DSA-87 + ECDSA P-384 profile.
    Default,
    /// Strict ML-DSA-87-only profile.
    Strict,
}

impl Profile {
    /// Every currently defined profile.
    pub const ALL: [Self; 2] = [Self::Default, Self::Strict];
}

/// A nonempty set of accepted profiles.
///
/// The backing collection is a `BTreeSet`, so ordering is deterministic and
/// duplicate *identical* profiles collapse. A `LogConfig` conflict is still a
/// conflict even if only this set differs; it is never silently unioned.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProfileSet(BTreeSet<Profile>);

impl ProfileSet {
    /// Builds a nonempty profile set.
    pub fn new(profiles: impl IntoIterator<Item = Profile>) -> Result<Self, DomainError> {
        let set: BTreeSet<Profile> = profiles.into_iter().collect();
        if set.is_empty() {
            Err(DomainError::refused(RefusalReason::EmptyProfileSet))
        } else {
            Ok(Self(set))
        }
    }

    /// A set containing exactly one profile.
    pub fn singleton(profile: Profile) -> Self {
        Self(BTreeSet::from([profile]))
    }

    /// A set containing every currently defined profile.
    pub fn all() -> Self {
        Self(BTreeSet::from(Self::ALL_PROFILES))
    }

    const ALL_PROFILES: [Profile; 2] = Profile::ALL;

    /// Whether `profile` is present.
    pub fn contains(&self, profile: Profile) -> bool {
        self.0.contains(&profile)
    }

    /// Number of distinct profiles.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the set is empty. Valid construction makes this `false`.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates in deterministic profile order.
    pub fn iter(&self) -> impl Iterator<Item = Profile> + '_ {
        self.0.iter().copied()
    }
}
