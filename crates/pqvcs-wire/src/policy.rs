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
            if let Rule::Custody { floor_key, .. } = rule {
                if inactive(floor_key) {
                    return Err(RecordError::new(RecordErrorKind::NotEnabled, *at));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rec_codec::testenc as e;

    // Feature: m4-server-core, Property AT-13/AT-C11: policy/v1 positive and single-field negatives

    type Parts = Vec<(&'static str, Vec<u8>)>;

    /// `B(typedPK)` with an arbitrary algorithm and public-key width.
    fn pk_with(alg: &[u8], width: usize, fill: u8) -> Vec<u8> {
        e::b(&[e::b(alg), e::b(&vec![fill; width])].concat())
    }
    fn strict_pk(fill: u8) -> Vec<u8> {
        pk_with(b"ML-DSA-87", 2592, fill)
    }
    fn default_pk(fill: u8) -> Vec<u8> {
        pk_with(b"id-MLDSA87-ECDSA-P384-SHA512", 2689, fill)
    }
    fn voter(account: u8, pk: Vec<u8>, role: u64) -> Vec<u8> {
        [e::d(account), pk, e::u(role)].concat()
    }
    fn merge(pattern: &[u8], mode: u64) -> Vec<u8> {
        [e::u(2), e::b(pattern), e::u(mode)].concat()
    }
    fn grant(purpose: u64, account: u8, pattern: &[u8], effect: u64) -> Vec<u8> {
        [
            e::u(1),
            e::u(purpose),
            e::d(account),
            e::b(pattern),
            e::u(effect),
        ]
        .concat()
    }
    #[allow(clippy::too_many_arguments)]
    fn hold(
        trigger: u64,
        pattern: &[u8],
        parameter: u64,
        threshold: u64,
        eligible: &[u8],
        assurance: u64,
        ttl: u64,
        review: u64,
    ) -> Vec<u8> {
        let accounts: Vec<Vec<u8>> = eligible.iter().map(|a| e::d(*a)).collect();
        [
            e::u(3),
            e::u(trigger),
            e::b(pattern),
            e::u(parameter),
            e::u(threshold),
            e::list(&accounts),
            e::u(assurance),
            e::u(ttl),
            e::u(review),
        ]
        .concat()
    }
    fn service(usage: u64, region: &[u8], copy: u8) -> Vec<u8> {
        [
            e::u(4),
            e::u(usage),
            e::d(40),
            e::k(0x41),
            e::b(region),
            e::d(copy),
        ]
        .concat()
    }
    fn detector(required: u64) -> Vec<u8> {
        [e::u(5), e::k(0x51), e::k(0x52), e::u(required)].concat()
    }
    fn custody(pk: Vec<u8>) -> Vec<u8> {
        [e::u(6), e::d(60), pk].concat()
    }
    fn sorted(mut rules: Vec<Vec<u8>>) -> Vec<u8> {
        rules.sort();
        e::list(&rules)
    }
    fn parts() -> Parts {
        vec![
            ("tag", TAG.to_vec()),
            ("domain", e::d(1)),
            ("repo", e::b(b"")),
            ("epoch", e::u(0)),
            ("previous", e::b(b"")),
            ("proposer", e::d(10)),
            ("proposer_key", e::k(0x11)),
            ("threshold", e::u(1)),
            ("voters", e::list(&[voter(20, strict_pk(1), 2)])),
            ("e5_human", e::u(1)),
            ("e5_agent", e::u(2)),
            ("wait", e::u(0)),
            ("max_requests", e::u(8)),
            ("lifetime", e::u(3_600_000)),
            (
                "rules",
                sorted(vec![
                    merge(b"**", 1),
                    merge(b"docs/**", 2),
                    grant(1, 30, b"src/**", 1),
                    hold(1, b"**", 10, 1, &[20], 2, 86_400_000, 0),
                ]),
            ),
        ]
    }
    fn bytes(p: &Parts) -> Vec<u8> {
        p.iter().flat_map(|(_, v)| v.clone()).collect()
    }
    fn at(p: &Parts, name: &str) -> usize {
        p.iter()
            .take_while(|(n, _)| *n != name)
            .map(|(_, v)| v.len())
            .sum()
    }
    fn set(p: &mut Parts, name: &str, v: Vec<u8>) {
        p.iter_mut().find(|(n, _)| *n == name).unwrap().1 = v;
    }
    fn with(name: &str, v: Vec<u8>) -> Parts {
        let mut p = parts();
        set(&mut p, name, v);
        p
    }
    fn with_rule(rule: Vec<u8>) -> Parts {
        with("rules", e::list(&[rule]))
    }
    fn decode(p: &Parts) -> Result<Policy, RecordError> {
        Policy::decode(&bytes(p))
    }
    fn fail(kind: RecordErrorKind, offset: usize) -> Result<Policy, RecordError> {
        Err(RecordError::new(kind, offset))
    }
    fn rule_at(p: &Parts) -> usize {
        at(p, "rules") + 4
    }

    #[test]
    fn positive_case_roundtrips_and_installs() {
        let p = parts();
        let bytes = bytes(&p);
        assert_eq!(TAG.len(), 16);
        let policy = Policy::decode(&bytes).unwrap();
        assert_eq!(policy.encode().unwrap(), bytes);
        assert_eq!(policy.check_installable(false), Ok(()));
        assert_eq!(policy.rules.len(), 4);
    }

    #[test]
    fn all_six_rule_kinds_roundtrip_and_detectors_need_qualification() {
        let rules = sorted(vec![
            merge(b"**", 3),
            grant(1 << 3, 31, b"a/b.txt", 2),
            hold(5, b"secrets/**", 0, 2, &[20, 21], 3, 1, 1),
            service(1, b"us-east-1", 7),
            detector(1),
            custody(default_pk(9)),
        ]);
        let mut p = with("rules", rules);
        set(
            &mut p,
            "voters",
            e::list(&[voter(20, strict_pk(1), 1), voter(21, default_pk(2), 2)]),
        );
        let bytes = bytes(&p);
        let policy = Policy::decode(&bytes).unwrap();
        assert_eq!(policy.encode().unwrap(), bytes);
        assert_eq!(policy.check_installable(true), Ok(()));
        // rules sort by kind: the detector binding is the fifth rule
        let layout = policy.build().unwrap().1;
        assert_eq!(
            policy.check_installable(false),
            Err(RecordError::new(
                RecordErrorKind::NotEnabled,
                layout.rules[4]
            ))
        );
        let no_detector: Vec<_> = policy
            .rules
            .iter()
            .filter(|r| !matches!(r, Rule::Detector { .. }))
            .cloned()
            .collect();
        let relaxed = Policy {
            rules: no_detector,
            ..policy.clone()
        };
        assert!(relaxed.check_installable(false).is_ok());
    }

    #[test]
    fn header_field_negatives() {
        let tag = |t: &[u8]| {
            let mut p = parts();
            set(&mut p, "tag", t.to_vec());
            decode(&p)
        };
        assert_eq!(
            tag(b"pqvcs/policy/v2\0\0"),
            fail(RecordErrorKind::UnknownRecord, 0)
        );
        assert_eq!(
            tag(b"pqvcs/policy/V1\0\0"),
            fail(RecordErrorKind::UnknownRecord, 0)
        );
        // domain wrong width
        assert_eq!(
            decode(&with("domain", e::b(&[1; 15]))),
            fail(RecordErrorKind::Malformed, 16)
        );
        // repo of 15 bytes, and a repo at the genesis epoch
        let p = with("repo", e::b(&[3; 15]));
        assert_eq!(decode(&p), fail(RecordErrorKind::Malformed, at(&p, "repo")));
        let p = with("repo", e::b(&[3; 16]));
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::InvalidValue, at(&p, "repo") + 4)
        );
        // previous: nonempty at epoch 0, empty after epoch 0, wrong width
        let p = with("previous", e::b(&[7; 48]));
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::InvalidValue, at(&p, "previous") + 4)
        );
        for previous in [e::b(b""), e::b(&[7; 47])] {
            let mut p = with("epoch", e::u(1));
            set(&mut p, "previous", previous);
            assert_eq!(
                decode(&p),
                fail(RecordErrorKind::InvalidValue, at(&p, "previous") + 4)
            );
        }
        // epoch 1 with a 48-byte previous decodes
        let mut p = with("epoch", e::u(1));
        set(&mut p, "previous", e::b(&[7; 48]));
        assert!(decode(&p).is_ok());
    }

    #[test]
    fn committee_negatives() {
        // threshold 0 and an unsatisfiable threshold
        for t in [0u64, 2] {
            let p = with("threshold", e::u(t));
            assert_eq!(
                decode(&p),
                fail(RecordErrorKind::InvalidValue, at(&p, "threshold") + 7)
            );
        }
        let first = at(&parts(), "voters") + 4;
        let voter_len = voter(20, strict_pk(1), 2).len();
        // proposer among the voters
        let p = with("voters", e::list(&[voter(10, strict_pk(1), 2)]));
        assert_eq!(decode(&p), fail(RecordErrorKind::InvalidValue, first));
        // unsorted, duplicate key
        let p = with(
            "voters",
            e::list(&[voter(21, strict_pk(1), 1), voter(20, strict_pk(2), 2)]),
        );
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::InvalidValue, first + voter_len)
        );
        let p = with(
            "voters",
            e::list(&[voter(20, strict_pk(1), 1), voter(21, strict_pk(1), 2)]),
        );
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::InvalidValue, first + voter_len)
        );
        // role 3, unknown key algorithm, key of the wrong width
        let p = with("voters", e::list(&[voter(20, strict_pk(1), 3)]));
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::InvalidValue, first + voter_len - 1)
        );
        let p = with(
            "voters",
            e::list(&[voter(20, pk_with(b"ML-DSA-65", 2592, 1), 1)]),
        );
        assert_eq!(decode(&p), fail(RecordErrorKind::InvalidValue, first + 28));
        let p = with(
            "voters",
            e::list(&[voter(20, pk_with(b"ML-DSA-87", 2591, 1), 1)]),
        );
        assert_eq!(decode(&p), fail(RecordErrorKind::Malformed, first + 37));
        // a voter count that cannot fit the remaining input
        let mut p = parts();
        set(
            &mut p,
            "voters",
            [vec![0xff; 4], voter(20, strict_pk(1), 2)].concat(),
        );
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::Malformed, at(&p, "voters"))
        );
    }

    #[test]
    fn scalar_field_negatives() {
        let cases: [(&str, u64); 8] = [
            ("e5_human", 2),
            ("e5_human", 3),
            ("e5_agent", 1),
            ("wait", 2),
            ("max_requests", 0),
            ("max_requests", 65),
            ("lifetime", 0),
            ("lifetime", MAX_REQUEST_LIFETIME_MS + 1),
        ];
        for (name, v) in cases {
            let p = with(name, e::u(v));
            assert_eq!(
                decode(&p),
                fail(RecordErrorKind::InvalidValue, at(&p, name) + 7),
                "{name}={v}"
            );
        }
        for (name, v) in [
            ("e5_human", 4),
            ("e5_agent", 4),
            ("max_requests", 64),
            ("lifetime", MAX_REQUEST_LIFETIME_MS),
        ] {
            assert!(decode(&with(name, e::u(v))).is_ok(), "{name}={v}");
        }
    }

    #[test]
    fn rule_list_negatives() {
        let a = merge(b"**", 1);
        let b = merge(b"**", 2);
        // unsorted, duplicate
        let p = with("rules", e::list(&[b.clone(), a.clone()]));
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::InvalidValue, rule_at(&p) + b.len())
        );
        let p = with("rules", e::list(&[a.clone(), a.clone()]));
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::InvalidValue, rule_at(&p) + a.len())
        );
        // unknown kinds
        for k in [0u64, 7] {
            let p = with_rule([e::u(k), e::b(b"")].concat());
            assert_eq!(
                decode(&p),
                fail(RecordErrorKind::InvalidValue, rule_at(&p) + 7)
            );
        }
        // trailing bytes
        let mut p = parts();
        let end = bytes(&p).len();
        p.push(("extra", vec![0]));
        assert_eq!(decode(&p), fail(RecordErrorKind::TrailingBytes, end));
    }

    #[test]
    fn grant_and_merge_negatives() {
        let p = with_rule(grant(1, 30, b"src/**", 1));
        let s = rule_at(&p);
        assert!(decode(&p).is_ok());
        // purpose must be exactly one bit
        for purpose in [0u64, 3] {
            let p = with_rule(grant(purpose, 30, b"src/**", 1));
            assert_eq!(decode(&p), fail(RecordErrorKind::InvalidValue, s + 15));
        }
        // effect 0 and 3, last byte of the U
        for effect in [0u64, 3] {
            let p = with_rule(grant(1, 30, b"src/**", effect));
            assert_eq!(
                decode(&p),
                fail(RecordErrorKind::InvalidValue, s + 40 + 6 + 7)
            );
        }
        // patterns outside the grammar, at the first pattern byte
        for bad in [
            &b"*"[..],
            b"a//b",
            b"../x",
            b"./x",
            b"/a",
            b"a/",
            b"a/**/b",
            b"a b",
            b"src/*",
            b"",
            b"**/x",
        ] {
            let p = with_rule(grant(1, 30, bad, 1));
            assert_eq!(
                decode(&p),
                fail(RecordErrorKind::InvalidValue, s + 40),
                "{bad:?}"
            );
        }
        // pattern beyond the 4096 byte bound
        let p = with_rule(grant(1, 30, &[b'a'; 4097], 1));
        assert_eq!(decode(&p), fail(RecordErrorKind::Malformed, s + 36));
        // merge modes
        for mode in [0u64, 4] {
            let p = with_rule(merge(b"**", mode));
            assert_eq!(
                decode(&p),
                fail(RecordErrorKind::InvalidValue, s + 8 + 4 + 2 + 8 - 1)
            );
        }
        // accepted patterns
        for good in [&b"**"[..], b"a", b"a/b.c_d-e", b"a/b/**"] {
            assert!(decode(&with_rule(merge(good, 1))).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn hold_negatives() {
        let ok = |p: &Parts| decode(p).is_ok();
        let p = with_rule(hold(1, b"**", 5, 1, &[20], 2, 10, 0));
        let s = rule_at(&p);
        assert!(ok(&p));
        // 8 (k) + 8 (trigger) + 4+2 (pattern) puts the parameter at s + 22
        let param_last = s + 22 + 7;
        let threshold_last = s + 30 + 7;
        let list_at = s + 38;
        for trigger in [0u64, 7] {
            let p = with_rule(hold(trigger, b"**", 0, 1, &[20], 2, 10, 0));
            assert_eq!(decode(&p), fail(RecordErrorKind::InvalidValue, s + 15));
        }
        // trigger 1 needs a positive parameter; the others need zero
        for (trigger, parameter) in [(1u64, 0u64), (2, 1), (6, 9)] {
            let p = with_rule(hold(trigger, b"**", parameter, 1, &[20], 2, 10, 0));
            assert_eq!(
                decode(&p),
                fail(RecordErrorKind::InvalidValue, param_last),
                "{trigger}/{parameter}"
            );
        }
        // threshold zero, above the eligible count
        for threshold in [0u64, 2] {
            let p = with_rule(hold(1, b"**", 5, threshold, &[20], 2, 10, 0));
            assert_eq!(
                decode(&p),
                fail(RecordErrorKind::InvalidValue, threshold_last)
            );
        }
        // eligible accounts unsorted, duplicate
        for accounts in [[21u8, 20], [20, 20]] {
            let p = with_rule(hold(1, b"**", 5, 1, &accounts, 2, 10, 0));
            assert_eq!(
                decode(&p),
                fail(RecordErrorKind::InvalidValue, list_at + 4 + 20)
            );
        }
        // assurance, ttl, review flag (single eligible account: 4 + 20 bytes of list)
        let tail = list_at + 4 + 20;
        for assurance in [0u64, 4] {
            let p = with_rule(hold(1, b"**", 5, 1, &[20], assurance, 10, 0));
            assert_eq!(decode(&p), fail(RecordErrorKind::InvalidValue, tail + 7));
        }
        let p = with_rule(hold(1, b"**", 5, 1, &[20], 2, 0, 0));
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::InvalidValue, tail + 8 + 7)
        );
        let p = with_rule(hold(1, b"**", 5, 1, &[20], 2, 10, 2));
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::InvalidValue, tail + 16 + 7)
        );
    }

    #[test]
    fn service_detector_custody_negatives() {
        let p = with_rule(service(2, b"eu-west-1", 0));
        let s = rule_at(&p);
        assert!(decode(&p).is_ok());
        for usage in [0u64, 4] {
            let p = with_rule(service(usage, b"eu-west-1", 0));
            assert_eq!(decode(&p), fail(RecordErrorKind::InvalidValue, s + 15));
        }
        // region grammar
        let region_at = s + 8 + 8 + 20 + 52 + 4;
        for region in [&b"E"[..], b"a", b"UPPER", b"a_b", &[b'a'; 33]] {
            let p = with_rule(service(1, region, 0));
            assert_eq!(
                decode(&p),
                fail(RecordErrorKind::InvalidValue, region_at),
                "{region:?}"
            );
        }
        // copy ID must be zero unless usage 1
        let copy_at = region_at + 9 + 4;
        for usage in [2u64, 3] {
            let p = with_rule(service(usage, b"eu-west-1", 1));
            assert_eq!(decode(&p), fail(RecordErrorKind::InvalidValue, copy_at));
        }
        assert!(decode(&with_rule(service(1, b"eu-west-1", 1))).is_ok());
        // detector binding requires 1
        let p = with_rule(detector(0));
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::InvalidValue, rule_at(&p) + 8 + 52 + 52 + 7)
        );
        // custody floor key of an unknown algorithm
        let p = with_rule(custody(pk_with(b"RSA", 256, 1)));
        assert_eq!(
            decode(&p),
            fail(RecordErrorKind::InvalidValue, rule_at(&p) + 8 + 20 + 8)
        );
    }

    #[test]
    fn every_truncation_is_refused_at_or_before_the_cut() {
        let ok = bytes(&parts());
        for cut in 0..ok.len() {
            let e = Policy::decode(&ok[..cut]).unwrap_err();
            match e.kind {
                RecordErrorKind::Truncated => assert_eq!(e.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(e.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn install_rules_catchall_and_ambiguity() {
        // no catchall merge row
        let p = with("rules", sorted(vec![merge(b"docs/**", 1)]));
        let policy = decode(&p).unwrap();
        assert_eq!(
            policy.check_installable(true),
            Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                at(&p, "rules")
            ))
        );
        // no rules at all is not installable either
        let p = with("rules", e::list(&[]));
        assert_eq!(
            decode(&p).unwrap().check_installable(true),
            Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                at(&p, "rules")
            ))
        );
        // equal-specificity ambiguity: same pattern, different mode
        let a = merge(b"**", 1);
        let p = with("rules", sorted(vec![a.clone(), merge(b"**", 2)]));
        let policy = decode(&p).unwrap();
        assert_eq!(
            policy.check_installable(true),
            Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                rule_at(&p) + a.len()
            ))
        );
    }

    #[test]
    fn successor_must_chain_by_epoch_and_digest() {
        let prior = decode(&parts()).unwrap();
        let digest = [0xaa; 48];
        let next = |epoch: u64, previous: &[u8], domain: u8| {
            let mut p = with("epoch", e::u(epoch));
            set(&mut p, "previous", e::b(previous));
            set(&mut p, "domain", e::d(domain));
            (decode(&p).unwrap(), p)
        };
        let (good, _) = next(1, &digest, 1);
        assert_eq!(good.check_successor(&prior, &digest), Ok(()));
        let (skip, p) = next(2, &digest, 1);
        assert_eq!(
            skip.check_successor(&prior, &digest),
            Err(RecordError::new(
                RecordErrorKind::MonotonicityViolation,
                at(&p, "epoch") + 7
            ))
        );
        let (wrong, p) = next(1, &[0xbb; 48], 1);
        assert_eq!(
            wrong.check_successor(&prior, &digest),
            Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                at(&p, "previous") + 4
            ))
        );
        let (foreign, _) = next(1, &digest, 2);
        assert_eq!(
            foreign.check_successor(&prior, &digest),
            Err(RecordError::new(RecordErrorKind::ScopeMismatch, 20))
        );
    }

    #[test]
    fn inactive_profiles_are_never_admitted() {
        let mut p = parts();
        set(
            &mut p,
            "voters",
            e::list(&[voter(20, strict_pk(1), 1), voter(21, default_pk(2), 2)]),
        );
        let policy = decode(&p).unwrap();
        let first = at(&p, "voters") + 4;
        let second = first + voter(20, strict_pk(1), 1).len();
        assert_eq!(policy.admit(&ProfileSet::all()), Ok(()));
        assert_eq!(
            policy.admit(&ProfileSet::singleton(Profile::Strict)),
            Err(RecordError::new(RecordErrorKind::NotEnabled, second))
        );
        assert_eq!(
            policy.admit(&ProfileSet::singleton(Profile::Default)),
            Err(RecordError::new(RecordErrorKind::NotEnabled, first))
        );
    }
}
