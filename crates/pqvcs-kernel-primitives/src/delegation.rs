//! Key state enum and pure delegation verification helpers (Requirement 11).

use std::sync::Arc;

use crate::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use crate::crypto::{KeyId, Profile, PublicKey, Signature};
use crate::error::{DelegationError, PrimitiveError};
use crate::hash::HashAlgorithm;
use crate::record::{ActionRecord, DelegationRecord, DelegationScope, SignedHeader, SignedRecord};

/// The state of a key at an Identity_Position (Requirement 11.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyState {
    /// Added at an earlier Identity_Log index and not revoked or expired since.
    Valid,
    /// Not added at any earlier Identity_Log index.
    NotYetAdded,
    /// Revoked at an earlier Identity_Log index.
    Revoked,
    /// Expired, or retired by a rotation, at an earlier Identity_Log index.
    Expired,
}

/// The longest allowed delegation: 7 days in milliseconds (Requirement 11.8).
pub const MAX_DELEGATION_MS: u64 = 604_800_000;

/// Splits a path or pattern into `/`-separated segments.
fn segments(s: &[u8]) -> Vec<&[u8]> {
    s.split(|&b| b == b'/').collect()
}

/// Matches one segment against a pattern segment in which `*` matches any run
/// of bytes. Greedy with one backtrack point, so it runs in O(len²) at worst.
fn segment_matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    // After the last `*`: the pattern position after it and the text position it matched up to.
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p.saturating_add(1), t));
                p = p.saturating_add(1);
            }
            Some(&c) if Some(&c) == text.get(t) => {
                p = p.saturating_add(1);
                t = t.saturating_add(1);
            }
            _ => match star {
                Some((sp, st)) => {
                    let st = st.saturating_add(1);
                    star = Some((sp, st));
                    p = sp;
                    t = st;
                }
                None => return false,
            },
        }
    }
    pattern
        .get(p..)
        .is_some_and(|rest| rest.iter().all(|&b| b == b'*'))
}

/// Prefix byte marking a deny path pattern inside [`DelegationScope::patterns`].
///
/// Any pattern starting with `!` negates matching paths and overrides allow
/// patterns in the same scope regardless of order.
pub const DENY_PATTERN_PREFIX: u8 = b'!';

/// Splits raw scope patterns into `(allow, deny)` slices, stripping the leading
/// [`DENY_PATTERN_PREFIX`] from deny patterns.
pub fn split_scope_patterns(patterns: &[Vec<u8>]) -> (Vec<&[u8]>, Vec<&[u8]>) {
    let mut allow = Vec::new();
    let mut deny = Vec::new();
    for pat in patterns {
        if let Some(rest) = pat.strip_prefix(&[DENY_PATTERN_PREFIX]) {
            deny.push(rest);
        } else {
            allow.push(pat.as_slice());
        }
    }
    (allow, deny)
}

/// Whether `scope` permits `path`: at least one allow pattern matches via
/// [`path_matches`] and no `!`-prefixed deny pattern matches.
pub fn scope_covers_path(scope: &DelegationScope, path: &[u8]) -> bool {
    let mut allowed = false;
    for pat in &scope.patterns {
        if let Some(deny) = pat.strip_prefix(&[DENY_PATTERN_PREFIX]) {
            if path_matches(deny, path) {
                return false;
            }
        } else if path_matches(pat, path) {
            allowed = true;
        }
    }
    allowed
}

/// Whether `path` matches `pattern` (design.md, "Path patterns"; Requirement 11.5).
///
/// Both are `/`-separated, repo-relative byte strings. A pattern segment `**`
/// matches zero or more whole segments. In any other segment, `*` matches any
/// run of bytes, which can't contain `/` because segments don't. Every other
/// byte matches itself. Matching is byte-wise and case-sensitive, so paths
/// need not be UTF-8.
pub fn path_matches(pattern: &[u8], path: &[u8]) -> bool {
    let pat = segments(pattern);
    let segs = segments(path);
    // ok[j]: the first i pattern segments match the first j path segments.
    let mut ok = vec![false; segs.len().saturating_add(1)];
    if let Some(first) = ok.first_mut() {
        *first = true;
    }
    for p in &pat {
        let mut next = vec![false; ok.len()];
        if *p == b"**" {
            // `**` matches zero or more segments: carry any match forward.
            let mut reached = false;
            for (n, o) in next.iter_mut().zip(&ok) {
                reached |= *o;
                *n = reached;
            }
        } else {
            for (j, seg) in segs.iter().enumerate() {
                if ok.get(j).copied().unwrap_or(false)
                    && segment_matches(p, seg)
                    && let Some(n) = next.get_mut(j.saturating_add(1))
                {
                    *n = true;
                }
            }
        }
        ok = next;
    }
    ok.last().copied().unwrap_or(false)
}

/// Whether the delegation `d` covers the agent action `action` at the
/// envelope's `server_time` (Requirements 11.7, 11.8):
///
/// - [`DelegationError::TooLong`] if `expiry − not_before` exceeds 7 days;
/// - [`DelegationError::OutsideWindow`] unless `not_before <= server_time <= expiry`;
/// - [`DelegationError::NotCovered`] with reason `"agent run"` unless the
///   action's agent run ID is the delegation's, and `"workload"` unless the
///   action's device or workload ID is the delegation's workload ID
///   (Requirement 11.18);
/// - [`DelegationError::NotCovered`] unless one scope has the action's
///   repository, permits its action type, and has a pattern matching each of
///   its paths.
pub fn delegation_covers(
    d: &DelegationRecord,
    action: &ActionRecord,
    server_time: u64,
) -> Result<(), DelegationError> {
    if d.expiry.saturating_sub(d.not_before) > MAX_DELEGATION_MS {
        return Err(DelegationError::TooLong);
    }
    if server_time < d.not_before || server_time > d.expiry {
        return Err(DelegationError::OutsideWindow);
    }
    // A delegation is for one agent run of one workload: it covers no other.
    if action.agent_run.as_deref() != Some(d.agent_run.as_slice()) {
        return Err(DelegationError::NotCovered {
            reason: "agent run",
        });
    }
    if action.device != d.workload {
        return Err(DelegationError::NotCovered { reason: "workload" });
    }
    let repo_scopes: Vec<_> = d
        .scopes
        .iter()
        .filter(|s| s.repository == action.scope.repository)
        .collect();
    if repo_scopes.is_empty() {
        return Err(DelegationError::NotCovered {
            reason: "repository",
        });
    }
    let typed: Vec<_> = repo_scopes
        .into_iter()
        .filter(|s| s.actions.contains(&action.action_type))
        .collect();
    if typed.is_empty() {
        return Err(DelegationError::NotCovered {
            reason: "action type",
        });
    }
    let covered = typed.iter().any(|s| {
        action
            .scope
            .paths
            .iter()
            .all(|path| scope_covers_path(s, path))
    });
    if covered {
        Ok(())
    } else {
        Err(DelegationError::NotCovered { reason: "paths" })
    }
}

/// A delegation whose signature and duration have been verified.
///
/// This type is opaque and can only be constructed through verified delegation
/// paths (such as [`VerifiedDelegation::verify`]), so callers cannot forge an
/// unverified instance. It caches the delegator `Key_ID`, precomputed
/// `Entry_ID` digests for all supported hash algorithms, and a pre-parsed
/// agent verification key for repeated use.
#[derive(Debug, Clone)]
pub struct VerifiedDelegation {
    record: DelegationRecord,
    delegator: KeyId,
    profile: Profile,
    entry_id_sha384: Vec<u8>,
    entry_id_sha512: Vec<u8>,
    agent_key: Arc<ParsedVerifyKey>,
}

impl VerifiedDelegation {
    /// Verifies `signed` under `profile` with `delegator` and returns an
    /// opaque, reusable [`VerifiedDelegation`].
    ///
    /// Applies the exact same checks and error semantics as
    /// [`verify_delegation`].
    pub fn verify(
        signed: &SignedRecord<DelegationRecord>,
        profile: Profile,
        delegator: &PublicKey,
    ) -> Result<Self, PrimitiveError> {
        let payload = signed.decode_payload()?;
        let parsed = ParsedVerifyKey::from_public_key(delegator);
        let mut scratch = VerifyScratch::new().map_err(|_| DelegationError::BadSignature)?;
        verify_decoded_delegation(
            &payload.header,
            &payload.record,
            &signed.payload,
            &signed.signature,
            profile,
            &parsed,
            &mut scratch,
        )?;
        Ok(Self::from_verified(
            payload.record,
            profile,
            &signed.payload,
        ))
    }

    /// Builds a cached entry from a delegation record whose signature,
    /// profile, and duration have already been verified.
    #[doc(hidden)]
    pub fn from_verified(record: DelegationRecord, profile: Profile, payload: &[u8]) -> Self {
        let delegator = record.delegator;
        let entry_id_sha384 = HashAlgorithm::Sha384.digest(payload);
        let entry_id_sha512 = HashAlgorithm::Sha512.digest(payload);
        let agent_key = Arc::new(ParsedVerifyKey::from_public_key(&record.agent_public_key));
        Self {
            record,
            delegator,
            profile,
            entry_id_sha384,
            entry_id_sha512,
            agent_key,
        }
    }

    /// The verified delegation record.
    pub fn record(&self) -> &DelegationRecord {
        &self.record
    }

    /// The delegator's `Key_ID`.
    pub fn delegator(&self) -> KeyId {
        self.delegator
    }

    /// The signature profile under which this delegation was verified.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// The precomputed `Entry_ID` digest for `alg`.
    pub fn entry_id(&self, alg: HashAlgorithm) -> &[u8] {
        match alg {
            HashAlgorithm::Sha384 => &self.entry_id_sha384,
            HashAlgorithm::Sha512 => &self.entry_id_sha512,
        }
    }

    /// The precomputed `Key_ID` of the delegated agent public key.
    pub fn agent_key_id(&self) -> KeyId {
        self.agent_key.key_id()
    }

    /// The pre-parsed agent verification key handle.
    #[doc(hidden)]
    pub fn agent_verify_key(&self) -> &Arc<ParsedVerifyKey> {
        &self.agent_key
    }
}

/// Verifies an already-decoded delegation payload using a pre-parsed delegator
/// key and reusable verification scratch state.
///
/// Preserves the exact error precedence of [`verify_delegation`]:
/// 1. `record.delegator == delegator.key_id()` ([`DelegationError::BadSignature`]);
/// 2. `header.profile == profile` ([`PrimitiveError::ProfileMismatch`]);
/// 3. algorithm, component Key_IDs, and signature ([`DelegationError::BadSignature`]);
/// 4. duration `<= MAX_DELEGATION_MS` ([`DelegationError::TooLong`]).
#[doc(hidden)]
pub fn verify_decoded_delegation(
    header: &SignedHeader,
    record: &DelegationRecord,
    payload: &[u8],
    signature: &Signature,
    profile: Profile,
    delegator: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
) -> Result<(), PrimitiveError> {
    if record.delegator != delegator.key_id() {
        return Err(DelegationError::BadSignature.into());
    }
    if header.profile != profile {
        return Err(PrimitiveError::ProfileMismatch {
            expected: profile,
            found: header.profile.id().to_vec(),
        });
    }
    if header.alg != signature.alg() || signature.alg().profile() != profile {
        return Err(DelegationError::BadSignature.into());
    }
    if !delegator.matches_component_key_ids(&header.component_key_ids) {
        return Err(DelegationError::BadSignature.into());
    }
    if delegator
        .verify_signature(scratch, payload, signature)
        .is_err()
    {
        return Err(DelegationError::BadSignature.into());
    }
    if record.expiry.saturating_sub(record.not_before) > MAX_DELEGATION_MS {
        return Err(DelegationError::TooLong.into());
    }
    Ok(())
}

/// Checks a signed delegation (Requirements 11.6, 11.8) and returns its record:
/// `delegator` must be the key the record names, the signature must verify
/// under `profile` with that key, and the delegation must last at most 7 days.
///
/// A wrong key or a failing signature is [`DelegationError::BadSignature`].
/// Profile mismatches and decode errors are returned as they are.
pub fn verify_delegation(
    signed: &SignedRecord<DelegationRecord>,
    profile: Profile,
    delegator: &PublicKey,
) -> Result<DelegationRecord, PrimitiveError> {
    let payload = signed.decode_payload()?;
    let parsed = ParsedVerifyKey::from_public_key(delegator);
    let mut scratch = VerifyScratch::new().map_err(|_| DelegationError::BadSignature)?;
    verify_decoded_delegation(
        &payload.header,
        &payload.record,
        &signed.payload,
        &signed.signature,
        profile,
        &parsed,
        &mut scratch,
    )?;
    Ok(payload.record)
}
