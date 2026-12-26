use super::*;
use pqvcs_wire_test_support::rec_codec as e;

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
