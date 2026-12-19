//! Typed log configuration and binding validation.
//!
//! AT-04 is intentionally enforced in two layers. First, typed constructors
//! make width and emptiness mistakes unrepresentable. Second, admission accepts
//! only [`ValidatedLogConfig`], proof that the exact external identity fields
//! were checked against an independently supplied [`ExternalLogPin`].
//! [`LogConfigBook`] compares every admitted configuration's binding *before*
//! deciding whether it is an exact duplicate that can be de-duplicated.
//! De-duplication therefore cannot mask a configuration conflict or bypass pin
//! validation.

use std::collections::BTreeMap;

use crate::error::{DomainError, RefusalReason};
use crate::id::{AuthorityDomainId, GenesisPin, LogId, RepoLogId};

pub use pqvcs_wire::config::{Profile, ProfileSet};

/// A monotone authority-era number. Era zero is the genesis era.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuthorityEra(u64);

impl AuthorityEra {
    /// The genesis era.
    pub const GENESIS: Self = Self(0);

    /// Wraps an era number.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The era number.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The next era, or a bounded-domain error on overflow.
    pub fn successor(self) -> Result<Self, DomainError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(DomainError::refused(RefusalReason::BoundExceeded))
    }
}

/// What a configured log accepts.
///
/// The numeric values are the closed log-kind values shared by checkpoint/v2
/// and logkeycert/v2. Keeping them on the configuration type prevents an
/// adapter from inventing a parallel kind enumeration at the boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogKind {
    /// 1: a repository landing log.
    Repo,
    /// 2: an identity/approval log.
    Identity,
    /// 3: the authority journal log.
    AuthorityJournal,
    /// 4: an artifact log.
    Artifact,
}

impl LogKind {
    /// Every currently defined log kind.
    pub const ALL: [Self; 4] = [
        Self::Repo,
        Self::Identity,
        Self::AuthorityJournal,
        Self::Artifact,
    ];

    /// Closed numeric wire value.
    pub const fn wire_value(self) -> u64 {
        match self {
            Self::Repo => 1,
            Self::Identity => 2,
            Self::AuthorityJournal => 3,
            Self::Artifact => 4,
        }
    }

    /// Maps a closed numeric wire value to its type.
    pub const fn from_wire_value(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Repo),
            2 => Some(Self::Identity),
            3 => Some(Self::AuthorityJournal),
            4 => Some(Self::Artifact),
            _ => None,
        }
    }

    /// Certificate kind-mask bit, `1 << (kind - 1)`.
    pub const fn cert_kind_bit(self) -> u64 {
        match self {
            Self::Repo => 1,
            Self::Identity => 2,
            Self::AuthorityJournal => 4,
            Self::Artifact => 8,
        }
    }
}

/// Complete fixed configuration of one concrete log instance.
///
/// All fields are part of the binding compared by [`LogConfigBook`]. In
/// particular, a matching `LogId` does not make differing repository, kind,
/// genesis-pin, era or profile values interchangeable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    authority_domain: AuthorityDomainId,
    log_id: LogId,
    repo_log_id: RepoLogId,
    genesis_pin: GenesisPin,
    profiles: ProfileSet,
    authority_era: AuthorityEra,
    kind: LogKind,
}

impl LogConfig {
    /// Constructs a typed log configuration. Width and nonempty-set validation
    /// have already happened in the typed arguments.
    pub const fn new(
        authority_domain: AuthorityDomainId,
        log_id: LogId,
        repo_log_id: RepoLogId,
        genesis_pin: GenesisPin,
        profiles: ProfileSet,
        authority_era: AuthorityEra,
        kind: LogKind,
    ) -> Self {
        Self {
            authority_domain,
            log_id,
            repo_log_id,
            genesis_pin,
            profiles,
            authority_era,
            kind,
        }
    }

    /// Validates this configuration's local invariants.
    ///
    /// Most invariants are type-level, but keeping this as an explicit fallible
    /// gate gives the registry one place where every configuration is checked
    /// before either conflict detection or exact-duplicate de-duplication.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.profiles.is_empty() {
            Err(DomainError::refused(RefusalReason::EmptyProfileSet))
        } else {
            Ok(())
        }
    }

    /// Sixteen-byte authority-domain identifier.
    pub const fn authority_domain(&self) -> AuthorityDomainId {
        self.authority_domain
    }

    /// Concrete log-instance identifier.
    pub const fn log_id(&self) -> LogId {
        self.log_id
    }

    /// Repository-log identifier.
    pub const fn repo_log_id(&self) -> RepoLogId {
        self.repo_log_id
    }

    /// Genesis pin binding this log lineage.
    pub const fn genesis_pin(&self) -> GenesisPin {
        self.genesis_pin
    }

    /// Accepted profile set.
    pub const fn profiles(&self) -> &ProfileSet {
        &self.profiles
    }

    /// Authority era of this concrete log instance.
    pub const fn authority_era(&self) -> AuthorityEra {
        self.authority_era
    }

    /// Log kind.
    pub const fn kind(&self) -> LogKind {
        self.kind
    }

    /// The immutable externally pinned portion of this configuration.
    ///
    /// Era and accepted profiles are configuration state; the pin is the
    /// independently installed identity of the log lineage. Adapters must
    /// obtain the comparison pin from their trust store rather than trusting
    /// the copy carried alongside an incoming object.
    pub const fn external_pin(&self) -> ExternalLogPin {
        ExternalLogPin {
            authority_domain: self.authority_domain,
            log_id: self.log_id,
            repo_log_id: self.repo_log_id,
            genesis_pin: self.genesis_pin,
            kind: self.kind,
        }
    }

    /// Validates this configuration against an independently supplied pin,
    /// returning the only representation admitted into a [`LogConfigBook`].
    pub fn validate_external_pin(
        &self,
        pin: &ExternalLogPin,
    ) -> Result<ValidatedLogConfig, DomainError> {
        pin.validate_config(self)
    }
}

/// A configuration whose exact external identity fields passed comparison with
/// an independently supplied [`ExternalLogPin`].
///
/// The private constructor keeps pin validation non-optional: [`CoreEvent`]
/// configuration and [`LogConfigBook`] insertion accept this representation,
/// never a raw [`LogConfig`]. The type cannot prove where the caller obtained
/// the pin; adapters must use the trust-store copy rather than one carried with
/// the incoming configuration.
///
/// [`CoreEvent`]: crate::CoreEvent
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLogConfig(LogConfig);

impl ValidatedLogConfig {
    /// The validated configuration.
    pub const fn config(&self) -> &LogConfig {
        &self.0
    }

    /// Extracts the validated configuration.
    pub fn into_config(self) -> LogConfig {
        self.0
    }
}

/// The externally pinned identity of one concrete log lineage.
///
/// This type deliberately contains no era or profile set: those can rotate or
/// be reconfigured, while the external pin is the stable evidence installed
/// independently of the server. All identifiers use the exact wire widths:
/// domain/log/repository identifiers are 16 bytes and the genesis pin is the
/// 48-byte genesis digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExternalLogPin {
    authority_domain: AuthorityDomainId,
    log_id: LogId,
    repo_log_id: RepoLogId,
    genesis_pin: GenesisPin,
    kind: LogKind,
}

impl ExternalLogPin {
    /// Constructs an external pin from typed fixed-width parts.
    pub const fn new(
        authority_domain: AuthorityDomainId,
        log_id: LogId,
        repo_log_id: RepoLogId,
        genesis_pin: GenesisPin,
        kind: LogKind,
    ) -> Self {
        Self {
            authority_domain,
            log_id,
            repo_log_id,
            genesis_pin,
            kind,
        }
    }

    /// Pinned authority domain.
    pub const fn authority_domain(&self) -> AuthorityDomainId {
        self.authority_domain
    }

    /// Pinned concrete log identifier.
    pub const fn log_id(&self) -> LogId {
        self.log_id
    }

    /// Pinned repository-log identifier.
    pub const fn repo_log_id(&self) -> RepoLogId {
        self.repo_log_id
    }

    /// Pinned genesis digest.
    pub const fn genesis_pin(&self) -> GenesisPin {
        self.genesis_pin
    }

    /// Pinned log kind.
    pub const fn kind(&self) -> LogKind {
        self.kind
    }

    /// Validates a configuration against this independent pin. A mismatch is
    /// exact and refuses before the configuration can be deduplicated or used.
    /// Success returns the admission-only validated representation.
    pub fn validate_config(&self, config: &LogConfig) -> Result<ValidatedLogConfig, DomainError> {
        config.validate()?;
        if config.authority_domain() != self.authority_domain {
            Err(DomainError::refused(RefusalReason::AuthorityDomainMismatch))
        } else if config.repo_log_id() != self.repo_log_id {
            Err(DomainError::refused(RefusalReason::RepoLogMismatch))
        } else if config.kind() != self.kind {
            Err(DomainError::refused(RefusalReason::LogKindMismatch))
        } else if config.genesis_pin() != self.genesis_pin {
            Err(DomainError::refused(RefusalReason::GenesisPinMismatch))
        } else if config.log_id() != self.log_id {
            Err(DomainError::refused(RefusalReason::LogIdMismatch))
        } else {
            Ok(ValidatedLogConfig(config.clone()))
        }
    }
}

/// Whether insertion added a new binding or recognized an exact duplicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigInsertion {
    /// The configuration was not present and has been inserted.
    Inserted,
    /// The exact same configuration was already present; nothing changed.
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RepoKindEra {
    repo_log_id: RepoLogId,
    kind: LogKind,
    authority_era: AuthorityEra,
}

/// Validated log configurations indexed both ways needed by the core.
///
/// The book never silently unions or overwrites bindings. It indexes a
/// concrete `LogId` and the `(RepoLogId, LogKind, AuthorityEra)` slot that
/// names the log lineage position. Exact duplicates are de-duplicated only
/// after the incoming configuration has been admitted as a
/// [`ValidatedLogConfig`] and compared against the full existing binding.
#[derive(Debug, Clone, Default)]
pub struct LogConfigBook {
    by_log_id: BTreeMap<LogId, LogConfig>,
    by_repo_kind_era: BTreeMap<RepoKindEra, LogId>,
}

impl LogConfigBook {
    /// An empty configuration book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a book from pin-validated configurations, applying AT-04 binding
    /// validation to every element before de-duplicating exact duplicates.
    pub fn from_configs(
        configs: impl IntoIterator<Item = ValidatedLogConfig>,
    ) -> Result<Self, DomainError> {
        let mut book = Self::new();
        for config in configs {
            book.insert(config)?;
        }
        Ok(book)
    }

    /// Inserts or de-duplicates one pin-validated configuration.
    ///
    /// The [`ValidatedLogConfig`] type proves that external-pin validation has
    /// already succeeded before either index is consulted for duplicate
    /// collapse. A conflict is reported with the first binding dimension that
    /// differs in domain, repository, kind, pin, era, profile and log-ID order.
    pub fn insert(
        &mut self,
        validated: ValidatedLogConfig,
    ) -> Result<ConfigInsertion, DomainError> {
        let config = validated.into_config();
        config.validate()?;

        if let Some(existing) = self.by_log_id.get(&config.log_id()) {
            if *existing == config {
                return Ok(ConfigInsertion::Duplicate);
            }
            return Err(DomainError::refused(binding_mismatch(existing, &config)));
        }

        let slot = RepoKindEra {
            repo_log_id: config.repo_log_id(),
            kind: config.kind(),
            authority_era: config.authority_era(),
        };
        if let Some(existing_log_id) = self.by_repo_kind_era.get(&slot) {
            if let Some(existing) = self.by_log_id.get(existing_log_id) {
                if *existing == config {
                    return Ok(ConfigInsertion::Duplicate);
                }
                return Err(DomainError::refused(binding_mismatch(existing, &config)));
            }
            return Err(DomainError::refused(RefusalReason::LogIdMismatch));
        }

        self.by_log_id.insert(config.log_id(), config.clone());
        self.by_repo_kind_era.insert(slot, config.log_id());
        Ok(ConfigInsertion::Inserted)
    }

    /// Looks up a concrete log by ID.
    pub fn get_by_log_id(&self, log_id: &LogId) -> Option<&LogConfig> {
        self.by_log_id.get(log_id)
    }

    /// Looks up a repository log slot.
    pub fn get_by_repo_kind_era(
        &self,
        repo_log_id: RepoLogId,
        kind: LogKind,
        authority_era: AuthorityEra,
    ) -> Option<&LogConfig> {
        let slot = RepoKindEra {
            repo_log_id,
            kind,
            authority_era,
        };
        self.by_repo_kind_era
            .get(&slot)
            .and_then(|log_id| self.by_log_id.get(log_id))
    }

    /// Looks up the repository log in any era. If multiple eras exist this
    /// deliberately returns `None`; callers must name the era rather than let
    /// an ordering accident choose one.
    pub fn get_repo_log(&self, repo_log_id: RepoLogId) -> Option<&LogConfig> {
        let mut found = None;
        for config in self.by_log_id.values() {
            if config.repo_log_id() == repo_log_id && config.kind() == LogKind::Repo {
                if found.is_some() {
                    return None;
                }
                found = Some(config);
            }
        }
        found
    }

    /// Number of concrete log configurations.
    pub fn len(&self) -> usize {
        self.by_log_id.len()
    }

    /// Whether no configurations are present.
    pub fn is_empty(&self) -> bool {
        self.by_log_id.is_empty()
    }

    /// Iterates configurations ordered by concrete log ID.
    pub fn iter(&self) -> impl Iterator<Item = &LogConfig> {
        self.by_log_id.values()
    }
}

fn binding_mismatch(existing: &LogConfig, incoming: &LogConfig) -> RefusalReason {
    if existing.authority_domain() != incoming.authority_domain() {
        RefusalReason::AuthorityDomainMismatch
    } else if existing.repo_log_id() != incoming.repo_log_id() {
        RefusalReason::RepoLogMismatch
    } else if existing.kind() != incoming.kind() {
        RefusalReason::LogKindMismatch
    } else if existing.genesis_pin() != incoming.genesis_pin() {
        RefusalReason::GenesisPinMismatch
    } else if existing.authority_era() != incoming.authority_era() {
        RefusalReason::AuthorityEraMismatch
    } else if existing.profiles() != incoming.profiles() {
        RefusalReason::ProfileSetMismatch
    } else {
        RefusalReason::LogIdMismatch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn byte_id<T>(byte: u8) -> T
    where
        T: FixedTestId,
    {
        T::make(byte)
    }

    trait FixedTestId {
        fn make(byte: u8) -> Self;
    }

    impl FixedTestId for AuthorityDomainId {
        fn make(byte: u8) -> Self {
            Self::from_array([byte; 16])
        }
    }
    impl FixedTestId for LogId {
        fn make(byte: u8) -> Self {
            Self::from_array([byte; 16])
        }
    }
    impl FixedTestId for RepoLogId {
        fn make(byte: u8) -> Self {
            Self::from_array([byte; 16])
        }
    }
    impl FixedTestId for GenesisPin {
        fn make(byte: u8) -> Self {
            Self::from_array([byte; 48])
        }
    }

    fn config(byte: u8) -> LogConfig {
        LogConfig::new(
            byte_id(byte),
            byte_id(byte),
            byte_id(byte),
            byte_id(byte),
            ProfileSet::all(),
            AuthorityEra::GENESIS,
            LogKind::Repo,
        )
    }

    fn validated(config: &LogConfig) -> ValidatedLogConfig {
        let pin = ExternalLogPin::new(
            config.authority_domain(),
            config.log_id(),
            config.repo_log_id(),
            config.genesis_pin(),
            config.kind(),
        );
        pin.validate_config(config).expect("matching test pin")
    }

    #[test]
    fn exact_duplicates_dedup_only_after_validation() {
        let first = config(1);
        let mut book = LogConfigBook::new();
        assert_eq!(
            book.insert(validated(&first)).unwrap(),
            ConfigInsertion::Inserted
        );
        assert_eq!(
            book.insert(validated(&first)).unwrap(),
            ConfigInsertion::Duplicate
        );
        assert_eq!(book.len(), 1);
    }

    #[test]
    fn same_log_id_conflicting_pin_is_not_deduplicated() {
        let first = config(1);
        let mut changed = config(1);
        changed = LogConfig::new(
            changed.authority_domain(),
            changed.log_id(),
            changed.repo_log_id(),
            GenesisPin::from_array([9; 48]),
            changed.profiles().clone(),
            changed.authority_era(),
            changed.kind(),
        );
        let mut book = LogConfigBook::new();
        book.insert(validated(&first)).unwrap();
        assert_eq!(
            book.insert(validated(&changed)).unwrap_err(),
            DomainError::refused(RefusalReason::GenesisPinMismatch)
        );
    }
}
