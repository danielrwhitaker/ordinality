// Feature: m4-server-core, AT-C18: concealment ACL intended-predicate/input
// mutants fail exactly without touching storage state.
use super::*;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_identity::http_request::{
    BodyId, Ctx, HashAlgorithm, Method, SignatureAlgorithm, SignedHeader,
};
use pqvcs_server_identity::identity_replay::PURPOSE_LAND;
use pqvcs_server_identity::identity_v2::PRINCIPAL_HUMAN;
use pqvcs_wire::policy::Voter;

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
        (b"space ", 5),
        (b"dir/space ", 9),
        (b"bad\\slash", 3),
        (b".git/config", 0),
        (".g\u{131}t/config".as_bytes(), 0),
        (b"src/GIT~1", 4),
        (b"src/ORD~1", 4),
        ("src/.g\u{200c}it".as_bytes(), 4),
        ("src/.o\u{feff}rd".as_bytes(), 4),
        ("src/.g\u{200c}\u{131}t".as_bytes(), 4),
        (b"src/.g\x01it", 4),
        (b"src/COM0", 4),
        (b"src/LPT0.txt", 4),
        ("src/COM\u{b9}".as_bytes(), 4),
        ("src/LPT\u{b2}.log".as_bytes(), 4),
        ("src/COM\u{b3}".as_bytes(), 4),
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
    let error =
        evaluate_concealment_acl(input(&request, &roster, &policy)).expect_err("invalid policy");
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
    let roster = move |key: &[u8; 48]| match *key {
        k if k == KEY => Some(first),
        k if k == second => Some(ReplayedKey {
            account: OTHER_ACCOUNT,
            key: second,
            ..first
        }),
        _ => None,
    };
    let error = evaluate_concealment_acl(input(&request, &roster, &policy))
        .expect_err("split accounts must refuse");
    assert_eq!(error, ConcealmentAclError::concealed());
}

#[test]
fn replay_permit_enforces_replayed_prestate_purposes_and_keys() {
    use pqvcs_server_identity::governance_test_fixtures as gtf;
    let prestate = gtf::prestate();
    let (voter_account, voter_key) = (gtf::account(gtf::VOTER1), gtf::key(gtf::VOTER1));
    let header = SignedHeader {
        profile: Profile::Strict,
        algorithm: SignatureAlgorithm::MlDsa87,
        key_ids: vec![voter_key],
    };
    // VOTER1 lacks PURPOSE_LAND in the replayed roster, so replay_permit conceals.
    assert_eq!(
        replay_permit(&prestate, header.clone(), voter_account)
            .expect_err("missing PURPOSE_LAND")
            .kind(),
        ConcealmentAclErrorKind::Concealed
    );
    // With a matching replayed purpose (PURPOSE_REVIEW_BIT), ACL grants a permit.
    let mut req = request();
    req.signed_header = header;
    let review_bit = pqvcs_server_identity::hard_authorization::PURPOSE_REVIEW_BIT;
    let pol = policy(vec![
        Rule::Grant {
            purpose: review_bit,
            account: voter_account,
            pattern: b"src/**".to_vec(),
            effect: 1,
        },
        Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        },
    ]);
    let mut acl_in = input(&req, &prestate, &pol);
    acl_in.purpose = review_bit;
    let permit = evaluate_concealment_acl(acl_in).expect("replayed review permit");
    assert_eq!(permit.principal().account, voter_account);
    assert_eq!(permit.principal().key, voter_key);
}
