//! Signer roster package (task 1.62): the pinned witness roster inside genesis.
//!
//! ```text
//! roster   = D(publicationLog) || B(origin) || U(epoch) || U(f) || U(q) || L(operator)
//! operator = D(operatorID) || L(B(noteVerifierKey)) || B(strictTypedPK) || B(monitorTypedPK)
//! ```
//!
//! Operators are sorted strictly by `operatorID`. `strictTypedPK` is empty only
//! when the strict profile is inactive ([`Roster::admit`]). The pin digest is
//! SHA-384 of the exact [`Roster::encode`] bytes; this crate has no hashing, so
//! the caller hashes. Every note key, strict key, monitor key and every
//! component of a typed key occurs once in the whole roster, and the publisher
//! note key is pinned separately and is never an operator ([`Roster::check_publisher`]).
//!
//! Wire table has no row for this package (design.md "Bootstrap package").
//! Assumptions where the design is silent: a note key is 1..=512 opaque bytes
//! (C2SP verifier-key text); the origin is 1..=1024 opaque bytes; quorum shape
//! is `1 <= q <= n`, `f < q` and `2q > n + f`, so any two quorums share at
//! least `f + 1` operators; the monitor key may be of either profile.
use std::collections::BTreeSet;

use crate::config::{Profile, ProfileSet};
use crate::rec_codec::{
    check_record_size, put_b, put_n, put_u64, Reader, RecordError, RecordErrorKind, Span,
};
use crate::wire::ALG_STRICT;

const MLDSA_PUBLIC_LEN: usize = 2_592;

/// Public-key components of a typed key: one for strict, two for composite.
pub fn typed_pk_components(typed_pk: &[u8], at: usize) -> Result<Vec<Vec<u8>>, RecordError> {
    let bad = || RecordError::new(RecordErrorKind::InvalidValue, at);
    let mut r = Reader::new(typed_pk);
    let alg = r.b().map_err(|_| bad())?;
    let public = r.b().map_err(|_| bad())?;
    r.finish().map_err(|_| bad())?;
    if alg.bytes == ALG_STRICT {
        return Ok(vec![public.bytes.to_vec()]);
    }
    let (pq, trad) = public
        .bytes
        .split_at_checked(MLDSA_PUBLIC_LEN)
        .ok_or_else(bad)?;
    Ok(vec![pq.to_vec(), trad.to_vec()])
}

use typed_pk_components as components;

/// Largest origin in bytes.
pub const MAX_ORIGIN_BYTES: usize = 1024;
/// Largest note verifier key in bytes.
pub const MAX_NOTE_KEY_BYTES: usize = 512;
/// Smallest encoded operator: `D` + three empty-or-short lists/`B` prefixes.
const MIN_OPERATOR_BYTES: usize = 32;

/// One witness operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operator {
    /// Operator ID.
    pub id: [u8; 16],
    /// C2SP note verifier keys, sorted and unique, at least one.
    pub note_keys: Vec<Vec<u8>>,
    /// Strict witness `typedPK` (strict profile), `None` when empty on the wire.
    pub strict_pk: Option<Vec<u8>>,
    /// Monitor `typedPK`.
    pub monitor_pk: Vec<u8>,
}

/// A decoded, fully checked roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roster {
    /// Publication log.
    pub log: [u8; 16],
    /// Publication origin.
    pub origin: Vec<u8>,
    /// Roster epoch; 0 at genesis.
    pub epoch: u64,
    /// Operator faults tolerated.
    pub f: u64,
    /// Quorum size.
    pub q: u64,
    /// Operators sorted by ID.
    pub operators: Vec<Operator>,
}

/// Offsets of the decisive bytes of one operator.
#[derive(Debug, Default)]
struct OperatorAt {
    #[cfg_attr(not(test), allow(dead_code))]
    id: usize,
    notes: Vec<usize>,
    strict: usize,
    monitor: usize,
}

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

/// Profile of a non-empty `typedPK` span (content of `B(typedPK)`), with
/// offsets as in the original record.
fn profile_of(span: &Span<'_>) -> Result<Profile, RecordError> {
    let mut wrapped = Vec::new();
    put_b(&mut wrapped, span.bytes)?;
    Reader::new(&wrapped)
        .typed_pk()
        .map(|(profile, _)| profile)
        .map_err(|e| {
            RecordError::new(
                e.kind,
                e.offset.saturating_sub(4).saturating_add(span.start),
            )
        })
}

impl Roster {
    /// Decodes exactly one roster and enforces every rule visible in the bytes.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        let log = r.d()?;
        let origin_span = r.b_max(MAX_ORIGIN_BYTES)?;
        if origin_span.bytes.is_empty() {
            return Err(invalid(origin_span.start));
        }
        let epoch = r.u64()?;
        let f_at = r.pos();
        let f = r.u64()?;
        let q_at = r.pos();
        let q = r.u64()?;
        let count_at = r.pos();
        let count = r.count(MIN_OPERATOR_BYTES)?;
        if count == 0 {
            return Err(invalid(count_at));
        }

        let mut operators: Vec<Operator> = Vec::new();
        let mut notes: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut parts: BTreeSet<Vec<u8>> = BTreeSet::new();
        for _ in 0..count {
            let id_at = r.pos();
            let id = r.d()?;
            if operators.last().is_some_and(|prev| prev.id >= id) {
                return Err(invalid(id_at.saturating_add(4)));
            }
            let note_count = r.count(5)?;
            if note_count == 0 {
                return Err(invalid(id_at.saturating_add(20)));
            }
            let mut note_keys: Vec<Vec<u8>> = Vec::new();
            for _ in 0..note_count {
                let span = r.b_max(MAX_NOTE_KEY_BYTES)?;
                let ordered = note_keys
                    .last()
                    .is_none_or(|prev| prev.as_slice() < span.bytes);
                if span.bytes.is_empty() || !ordered || !notes.insert(span.bytes.to_vec()) {
                    return Err(invalid(span.start));
                }
                note_keys.push(span.bytes.to_vec());
            }
            let strict_span = r.b()?;
            let strict_pk = if strict_span.bytes.is_empty() {
                None
            } else {
                if profile_of(&strict_span)? != Profile::Strict {
                    return Err(invalid(strict_span.start));
                }
                Some(strict_span.bytes.to_vec())
            };
            let monitor_span = r.b()?;
            if monitor_span.bytes.is_empty() {
                return Err(invalid(monitor_span.start));
            }
            profile_of(&monitor_span)?;
            for span in strict_pk
                .iter()
                .map(|_| &strict_span)
                .chain([&monitor_span])
            {
                for part in components(span.bytes, span.start)? {
                    if !parts.insert(part) {
                        return Err(invalid(span.start));
                    }
                }
            }
            operators.push(Operator {
                id,
                note_keys,
                strict_pk,
                monitor_pk: monitor_span.bytes.to_vec(),
            });
        }
        r.finish()?;

        let n = u64::try_from(operators.len()).unwrap_or(u64::MAX);
        if q == 0 || q > n {
            return Err(invalid(q_at.saturating_add(7)));
        }
        let two_q = q.checked_mul(2);
        let n_plus_f = n.checked_add(f);
        if f >= q || !two_q.zip(n_plus_f).is_some_and(|(a, b)| a > b) {
            return Err(invalid(f_at.saturating_add(7)));
        }
        Ok(Self {
            log,
            origin: origin_span.bytes.to_vec(),
            epoch,
            f,
            q,
            operators,
        })
    }

    fn build(&self) -> Result<(Vec<u8>, Vec<OperatorAt>), RecordError> {
        let mut out = Vec::new();
        put_b(&mut out, &self.log)?;
        put_b(&mut out, &self.origin)?;
        put_u64(&mut out, self.epoch);
        put_u64(&mut out, self.f);
        put_u64(&mut out, self.q);
        put_n(&mut out, self.operators.len())?;
        let mut at = Vec::new();
        for op in &self.operators {
            let mut a = OperatorAt {
                id: out.len().saturating_add(4),
                ..OperatorAt::default()
            };
            put_b(&mut out, &op.id)?;
            put_n(&mut out, op.note_keys.len())?;
            for key in &op.note_keys {
                put_n(&mut out, key.len())?;
                a.notes.push(out.len());
                out.extend_from_slice(key);
            }
            let strict = op.strict_pk.as_deref().unwrap_or(&[]);
            put_n(&mut out, strict.len())?;
            a.strict = out.len();
            out.extend_from_slice(strict);
            put_n(&mut out, op.monitor_pk.len())?;
            a.monitor = out.len();
            out.extend_from_slice(&op.monitor_pk);
            at.push(a);
        }
        Ok((out, at))
    }

    /// Canonical bytes; refuses anything `decode` would refuse.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let (bytes, _) = self.build()?;
        if Self::decode(&bytes)? != *self {
            return Err(invalid(0));
        }
        Ok(bytes)
    }

    /// The genesis roster is epoch 0 for the pinned publication log and origin.
    pub fn check_genesis(&self, log: &[u8; 16], origin: &[u8]) -> Result<(), RecordError> {
        let scope = |at| RecordError::new(RecordErrorKind::ScopeMismatch, at);
        if self.log != *log {
            return Err(scope(4));
        }
        let origin_at = 24;
        if self.origin != origin {
            return Err(scope(origin_at));
        }
        if self.epoch != 0 {
            return Err(invalid(
                origin_at
                    .saturating_add(self.origin.len())
                    .saturating_add(7),
            ));
        }
        Ok(())
    }

    /// Every key's profile is active; the strict key is present exactly when
    /// the strict profile is active. An inactive monitor profile or a missing
    /// strict key is refused at the key.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), RecordError> {
        let (_, at) = self.build()?;
        for (op, a) in self.operators.iter().zip(&at) {
            if active.contains(Profile::Strict) && op.strict_pk.is_none() {
                return Err(invalid(a.strict));
            }
            let mut wrapped = Vec::new();
            put_b(&mut wrapped, &op.monitor_pk)?;
            let (profile, _) = Reader::new(&wrapped).typed_pk()?;
            if !active.contains(profile) {
                return Err(RecordError::new(RecordErrorKind::NotEnabled, a.monitor));
            }
        }
        Ok(())
    }

    /// The publisher's note key is pinned separately and is never an operator
    /// (no self-witness); it never counts toward `q`.
    pub fn check_publisher(&self, publisher_note_key: &[u8]) -> Result<(), RecordError> {
        if publisher_note_key.is_empty() || publisher_note_key.len() > MAX_NOTE_KEY_BYTES {
            return Err(invalid(0));
        }
        let (_, at) = self.build()?;
        for (op, a) in self.operators.iter().zip(&at) {
            for (key, at) in op.note_keys.iter().zip(&a.notes) {
                if key == publisher_note_key {
                    return Err(RecordError::new(RecordErrorKind::ScopeMismatch, *at));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Profile;
    use crate::rec_codec::testenc as e;

    // Feature: m4-server-core, Property AT-06/AT-18: signer roster positive and single-field negatives

    fn strict_pk(fill: u8) -> Vec<u8> {
        [e::b(b"ML-DSA-87"), e::b(&vec![fill; 2592])].concat()
    }
    fn composite_pk(pq: u8, trad: u8) -> Vec<u8> {
        let public = [vec![pq; 2592], vec![trad; 97]].concat();
        [e::b(b"id-MLDSA87-ECDSA-P384-SHA512"), e::b(&public)].concat()
    }
    fn op(id: u8, notes: &[&[u8]], strict: Option<Vec<u8>>, monitor: Vec<u8>) -> Operator {
        Operator {
            id: [id; 16],
            note_keys: notes.iter().map(|n| n.to_vec()).collect(),
            strict_pk: strict,
            monitor_pk: monitor,
        }
    }
    fn roster() -> Roster {
        Roster {
            log: [7; 16],
            origin: b"log.example/roster".to_vec(),
            epoch: 0,
            f: 1,
            q: 3,
            operators: vec![
                op(1, &[b"n1+aaaa"], Some(strict_pk(1)), composite_pk(11, 11)),
                op(2, &[b"n2+bbbb"], Some(strict_pk(2)), composite_pk(12, 12)),
                op(
                    3,
                    &[b"n3+cccc", b"n3+dddd"],
                    Some(strict_pk(3)),
                    strict_pk(13),
                ),
                op(4, &[b"n4+eeee"], Some(strict_pk(4)), composite_pk(14, 14)),
            ],
        }
    }
    fn refused(r: &Roster) -> RecordError {
        r.encode().unwrap_err()
    }
    fn at(r: &Roster) -> Vec<OperatorAt> {
        r.build().unwrap().1
    }

    #[test]
    fn positive_roundtrips_and_is_canonical() {
        let r = roster();
        let bytes = r.encode().unwrap();
        assert_eq!(Roster::decode(&bytes).unwrap(), r);
        assert_eq!(Roster::decode(&bytes).unwrap().encode().unwrap(), bytes);
        assert_eq!(r.check_genesis(&[7; 16], b"log.example/roster"), Ok(()));
        assert_eq!(r.check_publisher(b"pub+zzzz"), Ok(()));
        assert_eq!(r.admit(&ProfileSet::all()), Ok(()));
    }

    #[test]
    fn duplicate_note_strict_monitor_or_component_refuses_at_the_key() {
        // duplicate note key across operators
        let mut r = roster();
        r.operators[1].note_keys = vec![b"n1+aaaa".to_vec()];
        assert_eq!(refused(&r), invalid(at(&r)[1].notes[0]));
        // duplicate strict key
        let mut r = roster();
        r.operators[1].strict_pk = Some(strict_pk(1));
        assert_eq!(refused(&r), invalid(at(&r)[1].strict));
        // monitor shares the ML-DSA component with another operator's strict key
        let mut r = roster();
        r.operators[1].monitor_pk = composite_pk(1, 12);
        assert_eq!(refused(&r), invalid(at(&r)[1].monitor));
        // monitor shares the ECDSA component with another operator's monitor
        let mut r = roster();
        r.operators[1].monitor_pk = composite_pk(12, 11);
        assert_eq!(refused(&r), invalid(at(&r)[1].monitor));
        // duplicate note key inside one operator
        let mut r = roster();
        r.operators[2].note_keys = vec![b"n3+cccc".to_vec(), b"n3+cccc".to_vec()];
        assert_eq!(refused(&r), invalid(at(&r)[2].notes[1]));
    }

    #[test]
    fn ordering_empty_and_profile_rules() {
        let mut r = roster();
        r.operators.swap(0, 1);
        assert_eq!(refused(&r), invalid(at(&r)[1].id));
        let mut r = roster();
        r.operators[0].note_keys.clear();
        assert_eq!(refused(&r).kind, RecordErrorKind::InvalidValue);
        let mut r = roster();
        r.operators[0].monitor_pk.clear();
        assert_eq!(refused(&r), invalid(at(&r)[0].monitor));
        // a composite key in the strict slot
        let mut r = roster();
        r.operators[0].strict_pk = Some(composite_pk(1, 1));
        assert_eq!(refused(&r), invalid(at(&r)[0].strict));
        // unknown monitor algorithm
        let mut r = roster();
        r.operators[0].monitor_pk = [e::b(b"RSA"), e::b(&[1; 8])].concat();
        assert_eq!(refused(&r).kind, RecordErrorKind::InvalidValue);
        let mut r = roster();
        r.operators.clear();
        assert_eq!(refused(&r).kind, RecordErrorKind::InvalidValue);
    }

    #[test]
    fn quorum_shape() {
        for (f, q) in [(1, 2), (0, 0), (0, 5), (3, 3), (2, 3)] {
            let mut r = roster();
            r.f = f;
            r.q = q;
            assert_eq!(
                refused(&r).kind,
                RecordErrorKind::InvalidValue,
                "f={f} q={q}"
            );
        }
        let mut r = roster();
        r.f = 0;
        r.q = 3;
        assert!(r.encode().is_ok());
    }

    #[test]
    fn wrong_genesis_or_origin_refuses() {
        let r = roster();
        assert_eq!(
            r.check_genesis(&[8; 16], b"log.example/roster"),
            Err(RecordError::new(RecordErrorKind::ScopeMismatch, 4))
        );
        assert_eq!(
            r.check_genesis(&[7; 16], b"log.example/other"),
            Err(RecordError::new(RecordErrorKind::ScopeMismatch, 24))
        );
        let mut later = roster();
        later.epoch = 1;
        let at_epoch = 24 + later.origin.len() + 7;
        assert_eq!(
            later.check_genesis(&[7; 16], &later.origin),
            Err(invalid(at_epoch))
        );
        let mut r = roster();
        r.origin.clear();
        assert_eq!(refused(&r), invalid(24));
    }

    #[test]
    fn publisher_is_never_an_operator_and_strict_key_follows_profile() {
        let r = roster();
        let a = at(&r);
        assert_eq!(
            r.check_publisher(b"n3+dddd"),
            Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                a[2].notes[1]
            ))
        );
        assert_eq!(
            r.check_publisher(b"").unwrap_err().kind,
            RecordErrorKind::InvalidValue
        );

        let mut missing = roster();
        missing.operators[1].strict_pk = None;
        assert!(missing.encode().is_ok());
        assert_eq!(
            missing.admit(&ProfileSet::all()),
            Err(invalid(at(&missing)[1].strict))
        );
        let default_only = ProfileSet::singleton(Profile::Default);
        assert_eq!(
            missing.admit(&default_only),
            Err(RecordError::new(
                RecordErrorKind::NotEnabled,
                at(&missing)[2].monitor
            ))
        );
    }

    #[test]
    fn truncation_and_trailing_bytes() {
        let bytes = roster().encode().unwrap();
        for cut in [0, 3, 19, 40, bytes.len() - 1] {
            assert!(Roster::decode(&bytes[..cut]).is_err(), "cut {cut}");
        }
        let mut extra = bytes;
        extra.push(0);
        assert_eq!(
            Roster::decode(&extra).unwrap_err().kind,
            RecordErrorKind::TrailingBytes
        );
    }
}
