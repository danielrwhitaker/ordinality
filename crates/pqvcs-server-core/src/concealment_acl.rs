//! Concealment ACL for authenticated object probes (task 4.36).
//!
//! This module is the sans-I/O authorization boundary between an authenticated
//! `http-request/v1` request and any object existence, metadata, byte or cache
//! probe. Its ordering is deliberately type-directed: evaluation produces a
//! [`ScopePermit`], and the storage/cache probe methods require that permit.
//! Callers cannot use this module to probe first and authorize later.
//!
//! The evaluator consumes only scope facts already established by request
//! authentication plus an exact replayed roster projection supplied by the
//! caller. It resolves the authenticated signer to the typed roster Key_ID,
//! requires that key to be active and to cover the requested purpose and
//! acceptance interval, binds the request context and signed
//! policy to the exact server-selected domain/repository/epoch, and applies
//! the policy grants for the canonical target path. Deny wins and absence of
//! a grant denies, matching `policy/v1`.
//!
//! A refusal caused by an unknown key, inactive or insufficient key, wrong
//! scope, missing grant or hard deny is intentionally one closed
//! [`ConcealmentAclErrorKind::Concealed`] value. A probe of an absent object
//! (or a backend permission refusal) is mapped to the same value and HTTP
//! status. Tests therefore compare complete error values, not only codes.
//! Backend failures other than absence/permission remain distinct because
//! they are availability facts, not target-existence facts.
//!
//! [`ScopedExistenceCache`] is optional and deliberately scoped by the full
//! authority scope, principal, purpose, canonical target and storage path.
//! It is not a cross-tenant cache. Its only lookup API requires a permit, so
//! even a cache hit is impossible before authorization. Positive entries are
//! bounded and must be invalidated by the owning adapter when it mutates the
//! underlying object; the core does not use wall-clock freshness or infer
//! invalidation from a cache hit.

use std::collections::BTreeMap;
use std::fmt;

use crate::config::Profile;
use crate::error::{ErrorClass, StorageFailure};
use crate::hard_authorization::{endpoint_matches, AcceptanceWindow};
use crate::http_request::{valid_signed_header_shape, HttpRequest, SignedHeader};
use crate::identity_replay::{Prestate, ReplayedKey};
use crate::identity_v2::PURPOSE_ALL;
use crate::metadata_admission::{valid_path, MAX_PATH_BYTES};
use crate::policy::{Policy, Rule};
use crate::storage::{StorageFs, StorageObjectMetadata, StoragePath};

/// HTTP status used for every concealed target outcome.
pub const CONCEALMENT_ACL_CONCEALED_STATUS: u16 = 403;
/// HTTP status for a malformed target or inconsistent evaluator input.
pub const CONCEALMENT_ACL_MALFORMED_STATUS: u16 = 400;
/// HTTP status for an internally inconsistent signed policy preimage.
pub const CONCEALMENT_ACL_INVALID_POLICY_STATUS: u16 = 500;
/// HTTP status for a non-concealable storage availability failure.
pub const CONCEALMENT_ACL_STORAGE_STATUS: u16 = 503;
/// Default positive-entry bound for [`ScopedExistenceCache`].
pub const DEFAULT_CONCEALMENT_CACHE_ENTRIES: usize = 1_024;
/// Maximum canonical repository target path bytes accepted by the ACL.
pub const MAX_CONCEALED_TARGET_BYTES: usize = MAX_PATH_BYTES;

/// Error kinds produced by concealment-ACL evaluation or probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConcealmentAclErrorKind {
    /// The target path, purpose, acceptance window or authenticated-request
    /// shape is malformed before any authorization decision.
    MalformedInput,
    /// The typed policy is not its own canonical encoding/decoding round trip.
    InvalidPolicy,
    /// The target is concealed. This one kind intentionally covers principal,
    /// scope and grant refusal as well as an absent or backend-denied object.
    Concealed,
    /// Storage failed in a way that is not an existence/authorization fact.
    Storage,
}

impl ConcealmentAclErrorKind {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_CONCEALMENT_ACL_MALFORMED_INPUT",
            Self::InvalidPolicy => "ERR_CONCEALMENT_ACL_INVALID_POLICY",
            Self::Concealed => "ERR_CONCEALMENT_ACL_CONCEALED",
            Self::Storage => "ERR_CONCEALMENT_ACL_STORAGE",
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::MalformedInput => ErrorClass::InvalidInput,
            Self::InvalidPolicy => ErrorClass::Internal,
            Self::Concealed => ErrorClass::Authorization,
            Self::Storage => ErrorClass::Storage,
        }
    }
}

/// Exact concealment-ACL failure.
///
/// `position` is the first invalid target byte for malformed targets, the
/// canonical-policy byte offset for invalid policies, and zero otherwise.
/// Concealed outcomes always use position zero so forbidden and absent target
/// errors compare equal byte-for-byte at this boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConcealmentAclError {
    kind: ConcealmentAclErrorKind,
    position: usize,
    storage: Option<StorageFailure>,
}

impl ConcealmentAclError {
    const fn new(kind: ConcealmentAclErrorKind, position: usize) -> Self {
        Self {
            kind,
            position,
            storage: None,
        }
    }

    const fn malformed(position: usize) -> Self {
        Self::new(ConcealmentAclErrorKind::MalformedInput, position)
    }

    const fn invalid_policy(position: usize) -> Self {
        Self::new(ConcealmentAclErrorKind::InvalidPolicy, position)
    }

    const fn concealed() -> Self {
        Self::new(ConcealmentAclErrorKind::Concealed, 0)
    }

    const fn storage(failure: StorageFailure) -> Self {
        Self {
            kind: ConcealmentAclErrorKind::Storage,
            position: 0,
            storage: Some(failure),
        }
    }

    /// Error kind.
    pub const fn kind(self) -> ConcealmentAclErrorKind {
        self.kind
    }

    /// Exact error position meaningful for the kind.
    pub const fn position(self) -> usize {
        self.position
    }

    /// Underlying storage failure when `kind` is [`ConcealmentAclErrorKind::Storage`].
    pub const fn storage_failure(self) -> Option<StorageFailure> {
        self.storage
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        self.kind.class()
    }

    /// Stable machine-readable code. Storage failures expose their own stable
    /// storage code because they are not target-existence facts.
    pub fn code(self) -> &'static str {
        self.storage.map_or(self.kind.code(), StorageFailure::code)
    }

    /// Adapter HTTP status mapping for this boundary.
    pub const fn http_status(self) -> u16 {
        match self.kind {
            ConcealmentAclErrorKind::MalformedInput => CONCEALMENT_ACL_MALFORMED_STATUS,
            ConcealmentAclErrorKind::InvalidPolicy => CONCEALMENT_ACL_INVALID_POLICY_STATUS,
            ConcealmentAclErrorKind::Concealed => CONCEALMENT_ACL_CONCEALED_STATUS,
            ConcealmentAclErrorKind::Storage => CONCEALMENT_ACL_STORAGE_STATUS,
        }
    }
}

impl fmt::Display for ConcealmentAclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at position {}", self.code(), self.position)
    }
}

impl std::error::Error for ConcealmentAclError {}

/// Exact server-selected request scope. Every field is authenticated context,
/// not a client-supplied object-existence fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConcealedScope {
    /// Authority domain identifier.
    pub domain: [u8; 16],
    /// Domain journal identifier.
    pub journal: [u8; 16],
    /// Raw repository identifier, or `None` for a domain operation.
    pub repo: Option<[u8; 16]>,
    /// Target log identifier.
    pub target_log: [u8; 16],
    /// Exact policy epoch at the replayed pre-state.
    pub policy_epoch: u64,
}

impl ConcealedScope {
    /// Whether this exact server scope equals the authenticated request context.
    pub fn matches_request(self, request: &HttpRequest) -> bool {
        request.ctx.domain == self.domain
            && request.ctx.journal == self.journal
            && request.ctx.repo == self.repo
            && request.ctx.target_log == self.target_log
            && request.ctx.policy_epoch == self.policy_epoch
    }
}

/// Read-only roster projection used by the evaluator.
///
/// Production callers implement this with the exact replayed journal
/// pre-state. The trait exists so deterministic simulations can supply the
/// same facts without performing unrelated journal replay.
pub trait ConcealmentKeyRoster {
    /// Returns replayed roster facts for one typed roster Key_ID.
    fn concealment_key_facts(&self, key: &[u8; 48]) -> Option<ReplayedKey>;

    /// Resolves the authenticated signed header to the typed roster Key_ID.
    ///
    /// Key IDs derive from the typed key, not from the signed-header component
    /// list for a composite key. The strict profile is special because its one
    /// component Key_ID is also the typed Key_ID. Composite implementations
    /// must use the exact replayed typed-key/component mapping; the default
    /// fails closed for composite headers.
    fn concealment_signer_key(&self, header: &SignedHeader) -> Option<[u8; 48]> {
        if header.profile == Profile::Strict {
            if let [key] = header.key_ids.as_slice() {
                return Some(*key);
            }
        }
        None
    }
}

impl ConcealmentKeyRoster for Prestate {
    fn concealment_key_facts(&self, key: &[u8; 48]) -> Option<ReplayedKey> {
        let mut facts = self.replayed_key(key)?;
        facts.active &= !self.account_frozen(&facts.account);
        Some(facts)
    }

    fn concealment_signer_key(&self, header: &SignedHeader) -> Option<[u8; 48]> {
        self.replayed_signer_key(header)
    }
}

impl<F> ConcealmentKeyRoster for F
where
    F: Fn(&[u8; 48]) -> Option<ReplayedKey>,
{
    fn concealment_key_facts(&self, key: &[u8; 48]) -> Option<ReplayedKey> {
        self(key)
    }
}

/// Input for one scoped object-probe authorization.
#[derive(Debug)]
pub struct ConcealmentAclInput<'a, R: ConcealmentKeyRoster + ?Sized> {
    /// Authenticated request produced by request authentication. This module
    /// does not authenticate the signature or consume a token; that must have
    /// already happened in task-4.35 request authentication.
    pub request: &'a HttpRequest,
    /// Exact replayed roster projection borrowed through the current authority
    /// read guard. Retain that guard until the permit is consumed; do not pass
    /// a detached historical snapshot while newer authority is installed.
    pub roster: &'a R,
    /// Exact signed policy preimage borrowed through the same live authority
    /// read guard as the roster. Mutable roster implementations must also
    /// keep the projection stable for the lifetime of this borrow.
    pub policy: &'a Policy,
    /// Server-selected scope expected for the route.
    pub scope: ConcealedScope,
    /// Canonical repository-relative target path used for grant evaluation.
    pub target_path: &'a [u8],
    /// Storage path in the scope-rooted backend. Must equal
    /// the canonical objects/target_path mapping exactly; adapters cannot
    /// substitute another object's path. The backend root must be selected
    /// for the exact scope before calling this boundary.
    pub storage_path: StoragePath,
    /// Exactly one defined purpose bit required of the signer and grant.
    pub purpose: u64,
    /// Acceptance interval covered by the signer key.
    pub window: AcceptanceWindow,
}

/// Principal facts established before a probe. The account is projected from
/// the roster, never claimed separately by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConcealedPrincipal {
    /// Account that owns the typed signer key.
    pub account: [u8; 16],
    /// Typed roster Key_ID resolved from the authenticated signed header.
    pub key: [u8; 48],
}

/// Proof that scope authorization completed immediately before one probe.
///
/// Fields are private and there is no public constructor. The only way to
/// obtain a value outside this module is successful [`evaluate_concealment_acl`].
/// The type is deliberately neither `Copy` nor `Clone`, and probing consumes it:
/// the borrow keeps the policy, roster and any enclosing authority read guard
/// live through the probe. Authority owners must supply references through
/// their current read guard, rather than cloning a detached historical cut.
///
/// An unused permit prevents replacing its borrowed roster or policy:
///
/// ```compile_fail,E0502
/// use pqvcs_server_core::{ConcealmentAclInput, ConcealmentKeyRoster, StorageFs,
///     evaluate_concealment_acl};
/// fn replace_roster<R: ConcealmentKeyRoster, S: StorageFs>(
///     roster: &mut R, replacement: R, policy: &pqvcs_server_core::policy::Policy,
///     request: &pqvcs_server_core::http_request::HttpRequest,
///     scope: pqvcs_server_core::ConcealedScope,
///     storage_path: pqvcs_server_core::StoragePath, storage: &mut S,
/// ) {
///     let permit = evaluate_concealment_acl(ConcealmentAclInput {
///         request, roster: &*roster, policy, scope, target_path: b"src/file",
///         storage_path, purpose: 1,
///         window: pqvcs_server_core::hard_authorization::AcceptanceWindow { lower_ms: 0, upper_ms: 1 },
///     }).unwrap();
///     *roster = replacement;
///     let _ = permit.probe_metadata(storage);
/// }
/// ```
///
/// ```compile_fail,E0502
/// use pqvcs_server_core::{ConcealmentAclInput, ConcealmentKeyRoster, StorageFs,
///     evaluate_concealment_acl};
/// fn supersede_policy<R: ConcealmentKeyRoster, S: StorageFs>(
///     roster: &R, policy: &mut pqvcs_server_core::policy::Policy,
///     request: &pqvcs_server_core::http_request::HttpRequest,
///     scope: pqvcs_server_core::ConcealedScope,
///     storage_path: pqvcs_server_core::StoragePath, storage: &mut S,
/// ) {
///     let permit = evaluate_concealment_acl(ConcealmentAclInput {
///         request, roster, policy: &*policy, scope, target_path: b"src/file",
///         storage_path, purpose: 1,
///         window: pqvcs_server_core::hard_authorization::AcceptanceWindow { lower_ms: 0, upper_ms: 1 },
///     }).unwrap();
///     policy.rules.clear();
///     let _ = permit.probe_metadata(storage);
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct ScopePermit<'a> {
    authority: std::marker::PhantomData<&'a ()>,
    scope: ConcealedScope,
    principal: ConcealedPrincipal,
    target_path: Vec<u8>,
    storage_path: StoragePath,
    purpose: u64,
}

impl ScopePermit<'_> {
    /// Exact authorized scope.
    pub const fn scope(&self) -> ConcealedScope {
        self.scope
    }

    /// Principal projected from the exact roster.
    pub const fn principal(&self) -> ConcealedPrincipal {
        self.principal
    }

    /// Canonical repository-relative target path.
    pub fn target_path(&self) -> &[u8] {
        &self.target_path
    }

    /// Exact storage object path bound to this permit.
    pub const fn storage_path(&self) -> &StoragePath {
        &self.storage_path
    }

    /// Purpose bit authorized for this probe.
    pub const fn purpose(&self) -> u64 {
        self.purpose
    }

    /// Probe object metadata for the exact bound storage path.
    ///
    /// Absence and backend permission denial are deliberately mapped to the
    /// same concealed error produced before this method for a forbidden target.
    pub fn probe_metadata<S: StorageFs>(
        self,
        storage: &mut S,
    ) -> Result<StorageObjectMetadata, ConcealmentAclError> {
        storage.stat(&self.storage_path).map_err(map_probe_failure)
    }

    /// Probe object bytes for the exact bound storage path.
    pub fn read_at<S: StorageFs>(
        self,
        storage: &mut S,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, ConcealmentAclError> {
        storage
            .read_at(&self.storage_path, offset, buf)
            .map_err(map_probe_failure)
    }
}

fn map_probe_failure(failure: StorageFailure) -> ConcealmentAclError {
    match failure {
        StorageFailure::NotFound | StorageFailure::PermissionDenied => {
            ConcealmentAclError::concealed()
        }
        other => ConcealmentAclError::storage(other),
    }
}

fn single_bit(purpose: u64) -> bool {
    purpose != 0 && purpose & PURPOSE_ALL == purpose && purpose.is_power_of_two()
}

fn segment_invalid_position(segment: &[u8], start: usize) -> Option<usize> {
    if segment.is_empty() {
        return Some(start);
    }
    if segment.ends_with(b".") {
        return Some(start.saturating_add(segment.len().saturating_sub(1)));
    }
    for (offset, byte) in segment.iter().enumerate() {
        if matches!(byte, b'\\' | 0) {
            return Some(start.saturating_add(offset));
        }
    }
    if segment == b"**" || segment.windows(2).any(|pair| pair == b"**") {
        return Some(
            segment
                .windows(2)
                .position(|pair| pair == b"**")
                .map_or(start, |position| start.saturating_add(position)),
        );
    }
    if segment.eq_ignore_ascii_case(b".git") || segment.eq_ignore_ascii_case(b".sor") {
        return Some(start);
    }
    let stem = segment
        .split(|byte| *byte == b'.')
        .next()
        .unwrap_or(segment);
    let upper = stem.to_ascii_uppercase();
    let device = matches!(upper.as_slice(), b"CON" | b"PRN" | b"AUX" | b"NUL")
        || matches!(
            upper.as_slice(),
            [b'C', b'O', b'M', digit] | [b'L', b'P', b'T', digit]
                if matches!(digit, b'1'..=b'9')
        );
    device.then_some(start)
}

fn first_invalid_target_byte(path: &[u8]) -> Option<usize> {
    if path.is_empty() {
        return Some(0);
    }
    if path.len() > MAX_CONCEALED_TARGET_BYTES {
        return Some(MAX_CONCEALED_TARGET_BYTES);
    }
    let mut segment_start = 0usize;
    for (index, byte) in path.iter().enumerate() {
        if *byte == b'/' {
            let Some(segment) = path.get(segment_start..index) else {
                return Some(segment_start);
            };
            if let Some(position) = segment_invalid_position(segment, segment_start) {
                return Some(position);
            }
            segment_start = index.saturating_add(1);
        }
    }
    let Some(segment) = path.get(segment_start..) else {
        return Some(segment_start);
    };
    segment_invalid_position(segment, segment_start)
}

fn validate_target(path: &[u8]) -> Result<(), ConcealmentAclError> {
    if valid_path(path, false) {
        Ok(())
    } else {
        Err(ConcealmentAclError::malformed(
            first_invalid_target_byte(path).unwrap_or(0),
        ))
    }
}

fn validate_policy(policy: &Policy) -> Result<(), ConcealmentAclError> {
    let encoded = policy
        .encode()
        .map_err(|error| ConcealmentAclError::invalid_policy(error.offset))?;
    let decoded = Policy::decode(&encoded)
        .map_err(|error| ConcealmentAclError::invalid_policy(error.offset))?;
    if decoded == *policy {
        Ok(())
    } else {
        Err(ConcealmentAclError::invalid_policy(0))
    }
}

fn resolve_principal<R: ConcealmentKeyRoster + ?Sized>(
    request: &HttpRequest,
    roster: &R,
    purpose: u64,
    window: AcceptanceWindow,
) -> Result<ConcealedPrincipal, ConcealmentAclError> {
    if window.lower_ms > window.upper_ms || !valid_signed_header_shape(&request.signed_header) {
        return Err(ConcealmentAclError::malformed(0));
    }
    let Some(signer_key) = roster.concealment_signer_key(&request.signed_header) else {
        return Err(ConcealmentAclError::concealed());
    };
    let Some(facts) = roster.concealment_key_facts(&signer_key) else {
        return Err(ConcealmentAclError::concealed());
    };
    if facts.key != signer_key
        || !facts.active
        || window.upper_ms >= facts.not_after_ms
        || facts.purposes & purpose != purpose
    {
        return Err(ConcealmentAclError::concealed());
    }
    Ok(ConcealedPrincipal {
        account: facts.account,
        key: signer_key,
    })
}

fn grant_allows(policy: &Policy, account: [u8; 16], purpose: u64, target: &[u8]) -> bool {
    let mut allow = false;
    let mut deny = false;
    for rule in &policy.rules {
        let Rule::Grant {
            purpose: granted_purpose,
            account: granted_account,
            pattern,
            effect,
        } = rule
        else {
            continue;
        };
        if *granted_purpose != purpose
            || *granted_account != account
            || !endpoint_matches(pattern, target)
        {
            continue;
        }
        if *effect == 2 {
            deny = true;
        } else if *effect == 1 {
            allow = true;
        }
    }
    allow && !deny
}

/// Authorizes principal, domain, repository, epoch and target before any
/// existence, metadata, byte or cache probe.
///
/// All authorization failures that could reveal target or repository existence
/// intentionally return the same [`ConcealmentAclError`] value. Malformed input
/// and invalid server policy remain distinct because they are parse/server
/// facts rather than target-existence facts.
pub fn evaluate_concealment_acl<'a, R: ConcealmentKeyRoster + ?Sized>(
    input: ConcealmentAclInput<'a, R>,
) -> Result<ScopePermit<'a>, ConcealmentAclError> {
    validate_target(input.target_path)?;
    if input.storage_path.is_root() || !single_bit(input.purpose) {
        return Err(ConcealmentAclError::malformed(0));
    }
    if !input.scope.matches_request(input.request) {
        return Err(ConcealmentAclError::concealed());
    }
    if input.policy.domain != input.scope.domain
        || input.policy.repo != input.scope.repo
        || input.policy.epoch != input.scope.policy_epoch
    {
        return Err(ConcealmentAclError::concealed());
    }
    validate_policy(input.policy)?;
    let mut path = b"objects/".to_vec();
    path.extend_from_slice(input.target_path);
    let storage_path = StoragePath::parse(&path).map_err(|_| ConcealmentAclError::malformed(0))?;
    if storage_path != input.storage_path {
        return Err(ConcealmentAclError::concealed());
    }
    let principal = resolve_principal(input.request, input.roster, input.purpose, input.window)?;
    if !grant_allows(
        input.policy,
        principal.account,
        input.purpose,
        input.target_path,
    ) {
        return Err(ConcealmentAclError::concealed());
    }
    Ok(ScopePermit {
        authority: std::marker::PhantomData,
        scope: input.scope,
        principal,
        target_path: input.target_path.to_vec(),
        storage_path,
        purpose: input.purpose,
    })
}

/// Cache key including tenant, principal, purpose and both path forms.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ExistenceCacheKey {
    scope: ConcealedScope,
    principal: ConcealedPrincipal,
    purpose: u64,
    target_path: Vec<u8>,
    storage_path: StoragePath,
}

impl ExistenceCacheKey {
    fn new(permit: &ScopePermit<'_>) -> Self {
        Self {
            scope: permit.scope,
            principal: permit.principal,
            purpose: permit.purpose,
            target_path: permit.target_path.clone(),
            storage_path: permit.storage_path.clone(),
        }
    }
}

/// Bounded positive metadata cache scoped against cross-tenant reuse.
///
/// This cache stores only successful metadata probes. Misses are never cached:
/// a negative cache entry would itself become a durable existence oracle and
/// would be difficult to invalidate correctly. The owning adapter must call
/// [`ScopedExistenceCache::invalidate_scope`] or [`ScopedExistenceCache::clear`]
/// when it mutates objects in the scope. Lookups are deterministic and there
/// is no wall-clock behavior in the core.
#[derive(Debug, Clone)]
pub struct ScopedExistenceCache {
    entries: BTreeMap<ExistenceCacheKey, StorageObjectMetadata>,
    max_entries: usize,
    probes: u64,
    hits: u64,
}

impl Default for ScopedExistenceCache {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            max_entries: DEFAULT_CONCEALMENT_CACHE_ENTRIES,
            probes: 0,
            hits: 0,
        }
    }
}

impl ScopedExistenceCache {
    /// Configured positive-entry bound.
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Number of cache lookups performed after successful authorization.
    pub const fn probe_count(&self) -> u64 {
        self.probes
    }

    /// Number of those lookups satisfied without a storage probe.
    pub const fn hit_count(&self) -> u64 {
        self.hits
    }

    /// Number of positive entries currently retained.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no positive entries are retained.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Probe metadata through the scoped cache. The required [`ScopePermit`]
    /// is the ordering witness: cache lookup happens only after authorization.
    pub fn probe_metadata<S: StorageFs>(
        &mut self,
        permit: ScopePermit<'_>,
        storage: &mut S,
    ) -> Result<StorageObjectMetadata, ConcealmentAclError> {
        self.probes = self.probes.saturating_add(1);
        let key = ExistenceCacheKey::new(&permit);
        if let Some(metadata) = self.entries.get(&key).copied() {
            self.hits = self.hits.saturating_add(1);
            return Ok(metadata);
        }
        let metadata = permit.probe_metadata(storage)?;
        if self.entries.len() < self.max_entries {
            self.entries.insert(key, metadata);
        }
        Ok(metadata)
    }

    /// Drops entries for one exact authority scope.
    pub fn invalidate_scope(&mut self, scope: ConcealedScope) {
        self.entries.retain(|key, _| key.scope != scope);
    }

    /// Drops every positive entry.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    // Feature: m4-server-core, AT-C18: concealment ACL intended-predicate/input
    // mutants fail exactly without touching storage state.
    use super::*;
    use crate::config::Profile;
    use crate::http_request::{
        BodyId, Ctx, HashAlgorithm, Method, SignatureAlgorithm, SignedHeader,
    };
    use crate::identity_replay::PURPOSE_LAND;
    use crate::identity_v2::PRINCIPAL_HUMAN;
    use crate::policy::Voter;

    const DOMAIN: [u8; 16] = [1; 16];
    const JOURNAL: [u8; 16] = [2; 16];
    const REPO: [u8; 16] = [3; 16];
    const TARGET_LOG: [u8; 16] = [4; 16];
    const ACCOUNT: [u8; 16] = [0x11; 16];
    const OTHER_ACCOUNT: [u8; 16] = [0x22; 16];
    const KEY: [u8; 48] = [0x31; 48];

    fn typed_pk(seed: u8) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(9u32).to_be_bytes());
        out.extend_from_slice(b"ML-DSA-87");
        out.extend_from_slice(&(2_592u32).to_be_bytes());
        out.extend_from_slice(&[seed; 2_592]);
        out
    }

    fn voter(seed: u8) -> Voter {
        Voter {
            account: [seed; 16],
            typed_pk: typed_pk(seed),
            role: 1,
        }
    }

    fn grant(account: [u8; 16], pattern: &[u8], effect: u64) -> Rule {
        Rule::Grant {
            purpose: PURPOSE_LAND,
            account,
            pattern: pattern.to_vec(),
            effect,
        }
    }

    fn policy(rules: Vec<Rule>) -> Policy {
        Policy {
            domain: DOMAIN,
            repo: Some(REPO),
            epoch: 7,
            previous: vec![0x77; 48],
            proposer_account: [0x10; 16],
            proposer_key: [0x10; 48],
            update_threshold: 2,
            voters: vec![voter(0x21), voter(0x22)],
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: false,
            max_requests: 1,
            request_lifetime_ms: 1_000,
            rules,
        }
    }

    fn base_policy() -> Policy {
        policy(vec![
            grant(ACCOUNT, b"src/**", 1),
            Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 1,
            },
        ])
    }

    fn scope() -> ConcealedScope {
        ConcealedScope {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: Some(REPO),
            target_log: TARGET_LOG,
            policy_epoch: 7,
        }
    }

    fn request() -> HttpRequest {
        HttpRequest {
            signed_header: SignedHeader {
                profile: Profile::Strict,
                algorithm: SignatureAlgorithm::MlDsa87,
                key_ids: vec![KEY],
            },
            ctx: Ctx {
                domain: DOMAIN,
                journal: JOURNAL,
                repo: Some(REPO),
                target_log: TARGET_LOG,
                policy_epoch: 7,
            },
            method: Method::Post,
            route: b"/v1/objects/status".to_vec(),
            body: BodyId {
                algorithm: HashAlgorithm::Sha384,
                digest: vec![6; 48],
            },
            token: [7; 16],
            nonce: [8; 16],
            expires_ms: 2_000,
        }
    }

    fn key_facts() -> ReplayedKey {
        ReplayedKey {
            account: ACCOUNT,
            key: KEY,
            generation: 1,
            principal_kind: PRINCIPAL_HUMAN,
            purposes: PURPOSE_LAND,
            not_after_ms: 9_000,
            active: true,
        }
    }

    fn roster(facts: Option<ReplayedKey>) -> impl Fn(&[u8; 48]) -> Option<ReplayedKey> {
        move |key| facts.filter(|facts| facts.key == *key)
    }

    fn input<'a, R: ConcealmentKeyRoster + ?Sized>(
        request: &'a HttpRequest,
        roster: &'a R,
        policy: &'a Policy,
    ) -> ConcealmentAclInput<'a, R> {
        ConcealmentAclInput {
            request,
            roster,
            policy,
            scope: scope(),
            target_path: b"src/secret.txt",
            storage_path: StoragePath::parse(b"objects/src/secret.txt").expect("path"),
            purpose: PURPOSE_LAND,
            window: AcceptanceWindow {
                lower_ms: 10,
                upper_ms: 20,
            },
        }
    }

    pub(crate) fn replay_permit(
        roster: &Prestate,
        header: SignedHeader,
        account: [u8; 16],
    ) -> Result<ConcealedPrincipal, ConcealmentAclError> {
        let mut request = request();
        request.signed_header = header;
        let policy = policy(vec![
            grant(account, b"src/**", 1),
            Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 1,
            },
        ]);
        evaluate_concealment_acl(input(&request, roster, &policy)).map(|permit| permit.principal())
    }

    #[test]
    fn unrelated_storage_path_cannot_receive_a_permit() {
        let request = request();
        let roster = roster(Some(key_facts()));
        let policy = base_policy();
        for path in [
            b"objects/private/secret.txt".as_slice(),
            b"objects/src-secret",
        ] {
            let mut candidate = input(&request, &roster, &policy);
            candidate.storage_path = StoragePath::parse(path).expect("path");
            assert_eq!(
                evaluate_concealment_acl(candidate).expect_err("wrong object"),
                ConcealmentAclError::concealed()
            );
        }
    }

    #[test]
    fn positive_authorization_produces_bound_permit() {
        let request = request();
        let roster = roster(Some(key_facts()));
        let policy = base_policy();
        let permit =
            evaluate_concealment_acl(input(&request, &roster, &policy)).expect("authorized target");
        assert_eq!(permit.scope(), scope());
        assert_eq!(permit.principal().account, ACCOUNT);
        assert_eq!(permit.principal().key, KEY);
        assert_eq!(permit.target_path(), b"src/secret.txt");
        assert_eq!(permit.storage_path().as_bytes(), b"objects/src/secret.txt");
        assert_eq!(permit.purpose(), PURPOSE_LAND);
    }

    #[test]
    fn scope_and_grant_mutants_are_one_concealed_error() {
        let roster = roster(Some(key_facts()));
        let policy = base_policy();
        for mutate in ["domain", "journal", "repo", "target-log", "epoch"] {
            let mut request = request();
            match mutate {
                "domain" => request.ctx.domain = [9; 16],
                "journal" => request.ctx.journal = [9; 16],
                "repo" => request.ctx.repo = Some([9; 16]),
                "target-log" => request.ctx.target_log = [9; 16],
                "epoch" => request.ctx.policy_epoch = 8,
                _ => unreachable!(),
            }
            let error = evaluate_concealment_acl(input(&request, &roster, &policy))
                .expect_err("scope mutant must refuse");
            assert_eq!(error, ConcealmentAclError::concealed(), "{mutate}");
            assert_eq!(error.http_status(), CONCEALMENT_ACL_CONCEALED_STATUS);
        }
    }

    #[test]
    fn key_mutants_are_one_concealed_error() {
        let request = request();
        let policy = base_policy();
        for mutate in ["unknown", "inactive", "expired", "purpose", "account"] {
            let mut facts = key_facts();
            match mutate {
                "unknown" => {
                    let roster = roster(None);
                    let error = evaluate_concealment_acl(input(&request, &roster, &policy))
                        .expect_err("unknown key");
                    assert_eq!(error, ConcealmentAclError::concealed());
                    continue;
                }
                "inactive" => facts.active = false,
                "expired" => facts.not_after_ms = 20,
                "purpose" => facts.purposes = 0,
                "account" => facts.account = OTHER_ACCOUNT,
                _ => unreachable!(),
            }
            let roster = roster(Some(facts));
            let error = evaluate_concealment_acl(input(&request, &roster, &policy))
                .expect_err("key mutant must refuse");
            assert_eq!(error, ConcealmentAclError::concealed(), "{mutate}");
        }
    }

    #[test]
    fn hard_deny_wins_over_allow() {
        let request = request();
        let roster = roster(Some(key_facts()));
        let policy = policy(vec![
            grant(ACCOUNT, b"src/**", 1),
            grant(ACCOUNT, b"src/secret.txt", 2),
            Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 1,
            },
        ]);
        let error = evaluate_concealment_acl(input(&request, &roster, &policy))
            .expect_err("hard deny must refuse");
        assert_eq!(error, ConcealmentAclError::concealed());
    }

    #[test]
    fn malformed_target_positions_are_exact() {
        let request = request();
        let roster = roster(Some(key_facts()));
        let policy = base_policy();
        for (path, position) in [
            (&b""[..], 0),
            (b"/leading", 0),
            (b"double//slash", 7),
            (b"trailing/", 9),
            (b"dot.", 3),
            (b"bad\\slash", 3),
            (b".git/config", 0),
            (b"**/x", 0),
        ] {
            let mut input = input(&request, &roster, &policy);
            input.target_path = path;
            let error = evaluate_concealment_acl(input).expect_err("malformed target");
            assert_eq!(error.kind(), ConcealmentAclErrorKind::MalformedInput);
            assert_eq!(error.position(), position, "path {path:?}");
            assert_eq!(error.http_status(), CONCEALMENT_ACL_MALFORMED_STATUS);
        }
    }

    #[test]
    fn invalid_policy_error_preserves_canonical_decode_position() {
        let request = request();
        let roster = roster(Some(key_facts()));
        let mut policy = base_policy();
        policy.update_threshold = 3;
        let encoded = policy.encode().expect("encode malformed typed policy");
        let expected = Policy::decode(&encoded)
            .expect_err("invalid typed policy")
            .offset;
        let error = evaluate_concealment_acl(input(&request, &roster, &policy))
            .expect_err("invalid policy");
        assert_eq!(error.kind(), ConcealmentAclErrorKind::InvalidPolicy);
        assert_eq!(error.position(), expected);
        assert_eq!(error.http_status(), CONCEALMENT_ACL_INVALID_POLICY_STATUS);
    }

    #[test]
    fn composite_header_fails_closed_without_exact_component_mapping() {
        let mut request = request();
        let second = [0x32; 48];
        request.signed_header.profile = Profile::Default;
        request.signed_header.algorithm = SignatureAlgorithm::CompositeMlDsa87EcdsaP384;
        request.signed_header.key_ids = vec![KEY, second];
        let policy = base_policy();
        let first = key_facts();
        let roster = move |key: &[u8; 48]| {
            if *key == KEY {
                Some(first)
            } else if *key == second {
                Some(ReplayedKey {
                    account: OTHER_ACCOUNT,
                    key: second,
                    ..first
                })
            } else {
                None
            }
        };
        let error = evaluate_concealment_acl(input(&request, &roster, &policy))
            .expect_err("split accounts must refuse");
        assert_eq!(error, ConcealmentAclError::concealed());
    }
}
