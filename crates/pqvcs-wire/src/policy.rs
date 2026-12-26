//! `policy/v1` (task 1.27): the signed repository or domain policy.
//!
//! ```text
//! tag(policy/v1) || D(domain) || B(repo) || U(epoch) || B(prev)
//!   || D(proposerAccount) || K(proposerKey) || U(updateThreshold)
//!   || L(voter) || U(e5Human) || U(e5Agent) || U(waitEnabled)
//!   || U(maxRequests) || U(requestLifetimeMs) || L(rule)
//! voter = D(account) || B(typedPK) || U(role 1 governance | 2 offline recovery)
//! ```
//!
//! There is no `SH` and `CTX` is not repeated: domain and repo are in the body.
//! Rules are `U(k)` then a body from offset 8: 1 grant, 2 merge, 3 hold/review,
//! 4 service trust, 5 detector binding, 6 publication custody. The rule list is
//! sorted and distinct by encoded bytes; absence denies and deny wins. There is
//! no regex, no glob-engine default and no unspecified review or runner body.
//!
//! Decoding enforces the closed sets, ordering, pattern grammar and the
//! cross-field rules visible in the bytes (proposer not a voter, no duplicate
//! keys, a satisfiable threshold). [`Policy::check_installable`] adds the
//! install-time rules (a catchall merge row, no ambiguous merge rows, no rule
//! the server cannot evaluate); [`Policy::check_successor`] checks the epoch
//! chain; [`Policy::admit`] refuses a key of an inactive profile.
//!
//! Wire table row 1.27; design.md "Policy body and closed rules". Assumptions
//! where the table is silent: epoch 0 is the domain template, so it carries an
//! empty repo; the threshold counts distinct voter accounts other than the
//! proposer; a region is `[a-z0-9-]{2,32}` as in the genesis RegionTag.

use std::collections::BTreeSet;

use crate::config::{Profile, ProfileSet};
use crate::rec_codec::{
    check_record_size, put_b, put_n, put_u64, Reader, RecordError, RecordErrorKind,
};

/// The exact tag, including the terminal NUL (16 bytes).
pub const TAG: &[u8] = b"pqvcs/policy/v1\0";
/// Largest pattern in bytes (table bound W3).
pub const MAX_PATTERN_BYTES: usize = 4096;
/// Largest `requestLifetimeMs` (seven days).
pub const MAX_REQUEST_LIFETIME_MS: u64 = 604_800_000;

/// A voter in the update committee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Voter {
    /// Account.
    pub account: [u8; 16],
    /// `typedPK` bytes: `B(algorithm)||B(publicBytes)`.
    pub typed_pk: Vec<u8>,
    /// 1 governance, 2 offline recovery.
    pub role: u64,
}

/// One policy rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    /// k=1: purpose bit, account, pattern, effect (1 allow, 2 hard deny).
    Grant {
        /// Exactly one identity/v2 purpose bit.
        purpose: u64,
        /// Account granted.
        account: [u8; 16],
        /// Path pattern.
        pattern: Vec<u8>,
        /// 1 allow, 2 hard deny.
        effect: u64,
    },
    /// k=2: merge mode (1 text, 2 binary, 3 conflict always).
    Merge {
        /// Path pattern.
        pattern: Vec<u8>,
        /// Mode.
        mode: u64,
    },
    /// k=3: hold or review.
    Hold {
        /// 1 deleted count, 2 protected path, 3 CI path, 4 rewrite, 5 secret, 6 missing evidence.
        trigger: u64,
        /// Path pattern.
        pattern: Vec<u8>,
        /// Positive for trigger 1, zero otherwise.
        parameter: u64,
        /// Votes needed, at least 1 and at most the eligible count.
        threshold: u64,
        /// Eligible accounts, sorted and unique.
        eligible: Vec<[u8; 16]>,
        /// 1 cooperative, 2 independent account, 3 isolated human.
        assurance: u64,
        /// Positive time to live in milliseconds.
        ttl_ms: u64,
        /// Whether a review is mandatory.
        review_required: bool,
    },
    /// k=4: service trust.
    Service {
        /// 1 copy ack, 2 status, 3 detector.
        usage: u64,
        /// Service account.
        service_account: [u8; 16],
        /// Enrolled key.
        enrolled_key: [u8; 48],
        /// Region tag.
        region: Vec<u8>,
        /// Copy ID, zero unless usage 1.
        copy_id: [u8; 16],
    },
    /// k=5: detector binding.
    Detector {
        /// SHA-384 of the approved executable.
        engine: [u8; 48],
        /// SHA-384 of the approved rule set.
        rule_set: [u8; 48],
    },
    /// k=6: publication custody.
    Custody {
        /// Operator.
        operator: [u8; 16],
        /// Floor `typedPK`.
        floor_key: Vec<u8>,
    },
}

impl Rule {
    const fn kind(&self) -> u64 {
        match self {
            Self::Grant { .. } => 1,
            Self::Merge { .. } => 2,
            Self::Hold { .. } => 3,
            Self::Service { .. } => 4,
            Self::Detector { .. } => 5,
            Self::Custody { .. } => 6,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_u64(out, self.kind());
        match self {
            Self::Grant {
                purpose,
                account,
                pattern,
                effect,
            } => {
                put_u64(out, *purpose);
                put_b(out, account)?;
                put_b(out, pattern)?;
                put_u64(out, *effect);
            }
            Self::Merge { pattern, mode } => {
                put_b(out, pattern)?;
                put_u64(out, *mode);
            }
            Self::Hold {
                trigger,
                pattern,
                parameter,
                threshold,
                eligible,
                assurance,
                ttl_ms,
                review_required,
            } => {
                put_u64(out, *trigger);
                put_b(out, pattern)?;
                put_u64(out, *parameter);
                put_u64(out, *threshold);
                put_n(out, eligible.len())?;
                for account in eligible {
                    put_b(out, account)?;
                }
                put_u64(out, *assurance);
                put_u64(out, *ttl_ms);
                put_u64(out, u64::from(*review_required));
            }
            Self::Service {
                usage,
                service_account,
                enrolled_key,
                region,
                copy_id,
            } => {
                put_u64(out, *usage);
                put_b(out, service_account)?;
                put_b(out, enrolled_key)?;
                put_b(out, region)?;
                put_b(out, copy_id)?;
            }
            Self::Detector { engine, rule_set } => {
                put_b(out, engine)?;
                put_b(out, rule_set)?;
                put_u64(out, 1);
            }
            Self::Custody {
                operator,
                floor_key,
            } => {
                put_b(out, operator)?;
                put_b(out, floor_key)?;
            }
        }
        Ok(())
    }
}

/// A decoded `policy/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository, `None` for the domain scope.
    pub repo: Option<[u8; 16]>,
    /// 0 at genesis, then previous + 1.
    pub epoch: u64,
    /// Empty at epoch 0, else the native hash of the exact prior payload.
    pub previous: Vec<u8>,
    /// Proposing account.
    pub proposer_account: [u8; 16],
    /// Proposing key.
    pub proposer_key: [u8; 48],
    /// Update threshold.
    pub update_threshold: u64,
    /// Voters, sorted by account then key.
    pub voters: Vec<Voter>,
    /// 1 collapsed, 4 full.
    pub e5_human: u64,
    /// 2 signed records, 3 reduced, 4 full.
    pub e5_agent: u64,
    /// Whether waiting is enabled.
    pub wait_enabled: bool,
    /// 1 to 64 requests per account.
    pub max_requests: u64,
    /// 1 to 604,800,000 milliseconds.
    pub request_lifetime_ms: u64,
    /// Rules, sorted and distinct by encoded bytes.
    pub rules: Vec<Rule>,
}

/// Offsets of the decisive bytes of a policy, derived from its canonical encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct Layout {
    domain: usize,
    #[doc(hidden)]
    pub repo: usize,
    #[doc(hidden)]
    pub epoch_last: usize,
    #[doc(hidden)]
    pub previous: usize,
    #[doc(hidden)]
    pub proposer_account: usize,
    #[doc(hidden)]
    pub threshold: usize,
    #[doc(hidden)]
    pub voters: Vec<usize>,
    rules_count: usize,
    rules: Vec<usize>,
}

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

fn segment_ok(segment: &[u8]) -> bool {
    (1..=255).contains(&segment.len())
        && segment != b"."
        && segment != b".."
        && segment
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn literal_ok(path: &[u8]) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATTERN_BYTES
        && path.split(|b| *b == b'/').all(segment_ok)
}

/// A pattern is exactly `**`, a canonical literal path, or a literal directory
/// followed by `/**`.
fn pattern_ok(pattern: &[u8]) -> bool {
    pattern == b"**" || literal_ok(pattern) || pattern.strip_suffix(b"/**").is_some_and(literal_ok)
}

#[doc(hidden)]
pub fn region_ok(region: &[u8]) -> bool {
    (2..=32).contains(&region.len())
        && region
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn pk_profile(typed_pk: &[u8]) -> Option<Profile> {
    let alg = Reader::new(typed_pk).b().ok()?;
    match alg.bytes {
        b"ML-DSA-87" => Some(Profile::Strict),
        b"id-MLDSA87-ECDSA-P384-SHA512" | b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512" => {
            Some(Profile::Default)
        }
        _ => None,
    }
}

fn read_pattern(r: &mut Reader<'_>) -> Result<Vec<u8>, RecordError> {
    let span = r.b_max(MAX_PATTERN_BYTES)?;
    if pattern_ok(span.bytes) {
        Ok(span.bytes.to_vec())
    } else {
        Err(invalid(span.start))
    }
}

fn read_rule(r: &mut Reader<'_>) -> Result<Rule, RecordError> {
    match r.u64_in(&[1, 2, 3, 4, 5, 6])? {
        1 => {
            let at = r.pos();
            let purpose = r.u64()?;
            if purpose.count_ones() != 1 {
                return Err(invalid(at.saturating_add(7)));
            }
            let account = r.d()?;
            let pattern = read_pattern(r)?;
            let effect = r.u64_in(&[1, 2])?;
            Ok(Rule::Grant {
                purpose,
                account,
                pattern,
                effect,
            })
        }
        2 => {
            let pattern = read_pattern(r)?;
            let mode = r.u64_in(&[1, 2, 3])?;
            Ok(Rule::Merge { pattern, mode })
        }
        3 => {
            let trigger = r.u64_range(1, 6)?;
            let pattern = read_pattern(r)?;
            let at = r.pos();
            let parameter = r.u64()?;
            if (trigger == 1) == (parameter == 0) {
                return Err(invalid(at.saturating_add(7)));
            }
            let threshold_at = r.pos();
            let threshold = r.u64()?;
            let count = r.count(20)?;
            let mut eligible: Vec<[u8; 16]> = Vec::new();
            for _ in 0..count {
                let item = r.pos();
                let account = r.d()?;
                if eligible.last().is_some_and(|prev| *prev >= account) {
                    return Err(invalid(item));
                }
                eligible.push(account);
            }
            let eligible_len = u64::try_from(eligible.len()).unwrap_or(u64::MAX);
            if threshold == 0 || threshold > eligible_len {
                return Err(invalid(threshold_at.saturating_add(7)));
            }
            let assurance = r.u64_range(1, 3)?;
            let at = r.pos();
            let ttl_ms = r.u64()?;
            if ttl_ms == 0 {
                return Err(invalid(at.saturating_add(7)));
            }
            let review_required = r.u64_in(&[0, 1])? == 1;
            Ok(Rule::Hold {
                trigger,
                pattern,
                parameter,
                threshold,
                eligible,
                assurance,
                ttl_ms,
                review_required,
            })
        }
        4 => {
            let usage = r.u64_range(1, 3)?;
            let service_account = r.d()?;
            let enrolled_key = r.k()?;
            let region = r.b()?;
            if !region_ok(region.bytes) {
                return Err(invalid(region.start));
            }
            let copy = r.b_exact(16)?;
            if usage != 1 && copy.bytes.iter().any(|b| *b != 0) {
                return Err(invalid(copy.start));
            }
            let mut copy_id = [0u8; 16];
            copy_id.copy_from_slice(copy.bytes);
            Ok(Rule::Service {
                usage,
                service_account,
                enrolled_key,
                region: region.bytes.to_vec(),
                copy_id,
            })
        }
        5 => {
            let engine = r.k()?;
            let rule_set = r.k()?;
            r.u64_in(&[1])?;
            Ok(Rule::Detector { engine, rule_set })
        }
        _ => {
            let operator = r.d()?;
            let (_, floor) = r.typed_pk()?;
            Ok(Rule::Custody {
                operator,
                floor_key: floor.to_vec(),
            })
        }
    }
}

impl Policy {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let domain = r.d()?;
        let repo_span = r.b()?;
        let repo = match repo_span.bytes.len() {
            0 => None,
            16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(repo_span.bytes);
                Some(a)
            }
            _ => {
                return Err(RecordError::new(
                    RecordErrorKind::Malformed,
                    repo_span.start.saturating_sub(4),
                ))
            }
        };
        let epoch = r.u64()?;
        let previous = r.b_max(64)?;
        if epoch == 0 {
            if repo.is_some() {
                return Err(invalid(repo_span.start));
            }
            if !previous.bytes.is_empty() {
                return Err(invalid(previous.start));
            }
        } else if !matches!(previous.bytes.len(), 48 | 64) {
            return Err(invalid(previous.start));
        }
        let proposer_account = r.d()?;
        let proposer_key = r.k()?;
        let threshold_at = r.pos();
        let update_threshold = r.u64()?;

        let voter_count = r.count(44)?;
        let mut voters: Vec<Voter> = Vec::new();
        let mut keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut accounts: BTreeSet<[u8; 16]> = BTreeSet::new();
        for _ in 0..voter_count {
            let at = r.pos();
            let account = r.d()?;
            let (_, pk) = r.typed_pk()?;
            let role = r.u64_in(&[1, 2])?;
            let ordered = voters
                .last()
                .is_none_or(|p| (p.account, p.typed_pk.as_slice()) < (account, pk));
            if account == proposer_account || !ordered || !keys.insert(pk.to_vec()) {
                return Err(invalid(at));
            }
            accounts.insert(account);
            voters.push(Voter {
                account,
                typed_pk: pk.to_vec(),
                role,
            });
        }
        let distinct = u64::try_from(accounts.len()).unwrap_or(u64::MAX);
        if update_threshold == 0 || update_threshold > distinct {
            return Err(invalid(threshold_at.saturating_add(7)));
        }

        let e5_human = r.u64_in(&[1, 4])?;
        let e5_agent = r.u64_in(&[2, 3, 4])?;
        let wait_enabled = r.u64_in(&[0, 1])? == 1;
        let max_requests = r.u64_range(1, 64)?;
        let request_lifetime_ms = r.u64_range(1, MAX_REQUEST_LIFETIME_MS)?;

        let rule_count = r.count(8)?;
        let mut rules = Vec::new();
        let mut last: Option<&[u8]> = None;
        for _ in 0..rule_count {
            let at = r.pos();
            let rule = read_rule(&mut r)?;
            let encoded = r.since(at);
            if last.is_some_and(|prev| prev >= encoded) {
                return Err(invalid(at));
            }
            last = Some(encoded);
            rules.push(rule);
        }
        r.finish()?;
        Ok(Self {
            domain,
            repo,
            epoch,
            previous: previous.bytes.to_vec(),
            proposer_account,
            proposer_key,
            update_threshold,
            voters,
            e5_human,
            e5_agent,
            wait_enabled,
            max_requests,
            request_lifetime_ms,
            rules,
        })
    }

    #[doc(hidden)]
    pub fn build(&self) -> Result<(Vec<u8>, Layout), RecordError> {
        let mut out = Vec::from(TAG);
        put_b(&mut out, &self.domain)?;
        let domain = out.len().saturating_sub(16);
        put_b(&mut out, self.repo.as_ref().map_or(&[][..], |r| &r[..]))?;
        let repo = out.len().saturating_sub(self.repo.map_or(0, |_| 16));
        put_u64(&mut out, self.epoch);
        let epoch_last = out.len().saturating_sub(1);
        put_b(&mut out, &self.previous)?;
        let previous = out.len().saturating_sub(self.previous.len());
        put_b(&mut out, &self.proposer_account)?;
        let proposer_account = out.len().saturating_sub(16);
        put_b(&mut out, &self.proposer_key)?;
        let threshold = out.len();
        put_u64(&mut out, self.update_threshold);
        put_n(&mut out, self.voters.len())?;
        let mut voters = Vec::new();
        for voter in &self.voters {
            voters.push(out.len());
            put_b(&mut out, &voter.account)?;
            put_b(&mut out, &voter.typed_pk)?;
            put_u64(&mut out, voter.role);
        }
        put_u64(&mut out, self.e5_human);
        put_u64(&mut out, self.e5_agent);
        put_u64(&mut out, u64::from(self.wait_enabled));
        put_u64(&mut out, self.max_requests);
        put_u64(&mut out, self.request_lifetime_ms);
        let rules_count = out.len();
        put_n(&mut out, self.rules.len())?;
        let mut rules = Vec::new();
        for rule in &self.rules {
            rules.push(out.len());
            rule.encode(&mut out)?;
        }
        Ok((
            out,
            Layout {
                domain,
                repo,
                epoch_last,
                previous,
                proposer_account,
                threshold,
                voters,
                rules_count,
                rules,
            },
        ))
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        self.build().map(|(bytes, _)| bytes)
    }

    /// Install-time rules. `detectors_qualified` says whether the server has an
    /// enabled, qualified detector implementation. A rule the server cannot
    /// evaluate is `NotEnabled` (refuse install, never a vacuous clean result);
    /// two merge rows with one pattern and different modes are ambiguous, and
    /// at least one catchall merge row is required.
    pub fn check_installable(&self, detectors_qualified: bool) -> Result<(), RecordError> {
        let (_, layout) = self.build()?;
        let mut modes: Vec<(&[u8], u64)> = Vec::new();
        for (rule, at) in self.rules.iter().zip(&layout.rules) {
            let needs_detector = matches!(rule, Rule::Detector { .. })
                || matches!(rule, Rule::Service { usage: 3, .. });
            if needs_detector && !detectors_qualified {
                return Err(RecordError::new(RecordErrorKind::NotEnabled, *at));
            }
            if let Rule::Merge { pattern, mode } = rule {
                if modes
                    .iter()
                    .any(|(p, m)| *p == pattern.as_slice() && m != mode)
                {
                    return Err(invalid(*at));
                }
                modes.push((pattern, *mode));
            }
        }
        if !modes.iter().any(|(p, _)| *p == b"**") {
            return Err(invalid(layout.rules_count));
        }
        Ok(())
    }

    /// Checks that `self` may follow `prior` (whose exact payload hashes to
    /// `prior_digest`): same domain and repo, epoch exactly prior + 1, and
    /// `previous` equal to the prior digest.
    pub fn check_successor(&self, prior: &Policy, prior_digest: &[u8]) -> Result<(), RecordError> {
        let (_, layout) = self.build()?;
        let mismatch = |at| RecordError::new(RecordErrorKind::ScopeMismatch, at);
        if self.domain != prior.domain {
            return Err(mismatch(layout.domain));
        }
        if self.repo != prior.repo {
            return Err(mismatch(layout.repo));
        }
        if prior.epoch.checked_add(1) != Some(self.epoch) {
            return Err(RecordError::new(
                RecordErrorKind::MonotonicityViolation,
                layout.epoch_last,
            ));
        }
        if self.previous != prior_digest {
            return Err(mismatch(layout.previous));
        }
        Ok(())
    }

    /// Admission: every key named by the policy must belong to an active
    /// profile. An inactive profile is never admitted.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), RecordError> {
        let (_, layout) = self.build()?;
        let inactive = |key: &[u8]| pk_profile(key).is_none_or(|p| !active.contains(p));
        for (voter, at) in self.voters.iter().zip(&layout.voters) {
            if inactive(&voter.typed_pk) {
                return Err(RecordError::new(RecordErrorKind::NotEnabled, *at));
            }
        }
        for (rule, at) in self.rules.iter().zip(&layout.rules) {
            if let Rule::Custody { floor_key, .. } = rule
                && inactive(floor_key)
            {
                return Err(RecordError::new(RecordErrorKind::NotEnabled, *at));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
