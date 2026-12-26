// Feature: m4-server-core, Property AT-C08: concealed target probes authorize scope before existence or cache access and restart with no cross-tenant existence oracle.
// Feature: m4-server-core, Property AT-C18: concealment ACL intended-predicate/input mutants fail exactly with unchanged storage state.

use pqvcs_server_admission::status_mapping::{
    map_concealment_acl_error, map_request_auth_error, PUBLIC_ACTION_FORBIDDEN_CODE,
    PUBLIC_AUTHENTICATE_HEADER, PUBLIC_AUTHENTICATE_VALUE, PUBLIC_AUTH_ERROR_CODE,
};
use pqvcs_server_concealment::concealment_acl::{
    evaluate_concealment_acl, ConcealedScope, ConcealmentAclError, ConcealmentAclErrorKind,
    ConcealmentAclInput, ScopePermit, ScopedExistenceCache, CONCEALMENT_ACL_CONCEALED_STATUS,
    CONCEALMENT_ACL_INVALID_POLICY_STATUS, CONCEALMENT_ACL_MALFORMED_STATUS,
    CONCEALMENT_ACL_STORAGE_STATUS,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::storage::StorageFs;
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_governance::request_auth::RequestAuthError;
use pqvcs_server_identity::hard_authorization::AcceptanceWindow;
use pqvcs_server_identity::http_request::{
    BodyId, Ctx, HashAlgorithm, Method, SignatureAlgorithm, SignedHeader,
};
use pqvcs_server_identity::identity_replay::{ReplayedKey, PURPOSE_LAND};
use pqvcs_server_sim::{SimStorageCounts, SimStorageFs, SimStorageOperation};
use pqvcs_wire::policy::{Policy, Rule};

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL: [u8; 16] = [2; 16];
const REPO: [u8; 16] = [3; 16];
const TARGET_LOG: [u8; 16] = [4; 16];
const ACCOUNT: [u8; 16] = [0x11; 16];

use pqvcs_server_sim_test_support::acl::{facts, grant};

fn policy_with(rules: Vec<Rule>) -> Policy {
    pqvcs_server_sim_test_support::acl::policy_with(DOMAIN, REPO, rules)
}

fn scope() -> ConcealedScope {
    pqvcs_server_sim_test_support::acl::scope(DOMAIN, JOURNAL, REPO, TARGET_LOG)
}
const KEY: [u8; 48] = [0x31; 48];

fn base_policy() -> Policy {
    policy_with(vec![
        grant(ACCOUNT, b"src/**", 1),
        Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        },
    ])
}

fn make_request(
    key: [u8; 48],
    scope: ConcealedScope,
) -> pqvcs_server_identity::http_request::HttpRequest {
    pqvcs_server_identity::http_request::HttpRequest {
        signed_header: SignedHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![key],
        },
        ctx: Ctx {
            domain: scope.domain,
            journal: scope.journal,
            repo: scope.repo,
            target_log: scope.target_log,
            policy_epoch: scope.policy_epoch,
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

fn make_roster(entries: Vec<ReplayedKey>) -> impl Fn(&[u8; 48]) -> Option<ReplayedKey> {
    move |key| entries.iter().find(|facts| facts.key == *key).copied()
}

fn input<'a, R: pqvcs_server_concealment::concealment_acl::ConcealmentKeyRoster + ?Sized>(
    request: &'a pqvcs_server_identity::http_request::HttpRequest,
    roster: &'a R,
    policy: &'a Policy,
    target: &'a [u8],
    storage: &[u8],
) -> ConcealmentAclInput<'a, R> {
    ConcealmentAclInput {
        request,
        roster,
        policy,
        scope: scope(),
        target_path: target,
        storage_path: StoragePath::parse(storage).expect("valid storage path"),
        purpose: PURPOSE_LAND,
        window: AcceptanceWindow {
            lower_ms: 10,
            upper_ms: 20,
        },
    }
}

fn assert_counts_unchanged(before: SimStorageCounts, after: SimStorageCounts) {
    assert_eq!(
        after, before,
        "authorization refusal performed an existence, metadata, byte or cache-adjacent storage probe"
    );
}

fn concealed_error(result: Result<ScopePermit<'_>, ConcealmentAclError>) -> ConcealmentAclError {
    let error = result.expect_err("mutant must refuse authorization");
    assert_eq!(error.kind(), ConcealmentAclErrorKind::Concealed);
    assert_eq!(error.position(), 0);
    assert_eq!(error.http_status(), CONCEALMENT_ACL_CONCEALED_STATUS);
    error
}

#[test]
fn atc08_authorized_hit_succeeds_and_forbidden_or_absent_targets_are_indistinguishable() {
    let mut storage = SimStorageFs::new();
    let object_path = StoragePath::parse(b"objects/src/secret.txt").expect("path");
    storage
        .create_exclusive(&object_path, b"secret-bytes")
        .expect("seed object");
    let seeded_counts = storage.counts();

    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, KEY)]);
    let request = make_request(KEY, scope());

    let authorized_permit = || {
        evaluate_concealment_acl(input(
            &request,
            &roster,
            &policy,
            b"src/secret.txt",
            b"objects/src/secret.txt",
        ))
        .expect("authorized hit")
    };
    let permit = authorized_permit();
    assert_eq!(
        storage.counts(),
        seeded_counts,
        "evaluation itself must not probe existence or metadata"
    );

    let metadata = permit
        .probe_metadata(&mut storage)
        .expect("authorized existing target");
    assert_eq!(metadata.generation, 0);
    assert_eq!(storage.counts().stat, seeded_counts.stat + 1);
    let mut bytes = [0u8; 6];
    let count = authorized_permit()
        .read_at(&mut storage, 0, &mut bytes)
        .expect("authorized byte read");
    assert_eq!(count, 6);
    assert_eq!(&bytes, b"secret");
    assert_eq!(storage.counts().read_at, seeded_counts.read_at + 1);

    let absent_permit = evaluate_concealment_acl(input(
        &request,
        &roster,
        &policy,
        b"src/absent.txt",
        b"objects/src/absent.txt",
    ))
    .expect("authorization of a potentially absent target is not itself an existence probe");
    let before_absent_probe = storage.counts();
    let absent_error = absent_permit
        .probe_metadata(&mut storage)
        .expect_err("absent target is concealed");
    assert_eq!(storage.counts().stat, before_absent_probe.stat + 1);

    let before_forbidden = storage.counts();
    let forbidden_error = concealed_error(evaluate_concealment_acl(input(
        &request,
        &roster,
        &policy,
        b"other/secret.txt",
        b"objects/src/secret.txt",
    )));
    assert_counts_unchanged(before_forbidden, storage.counts());
    assert_eq!(
        forbidden_error, absent_error,
        "forbidden and absent concealed targets must be indistinguishable"
    );
    assert_eq!(forbidden_error.code(), absent_error.code());
    assert_eq!(forbidden_error.http_status(), 403);

    storage.inject_failure(SimStorageOperation::Stat, StorageFailure::PermissionDenied);
    let permission_error = authorized_permit()
        .probe_metadata(&mut storage)
        .expect_err("backend permission refusal is also concealed");
    assert_eq!(permission_error, forbidden_error);
    storage.clear_failure(SimStorageOperation::Stat);
}

#[test]
fn atc08_cache_probe_requires_permit_is_scoped_and_does_not_survive_restart() {
    let mut storage = SimStorageFs::new();
    let object_path = StoragePath::parse(b"objects/src/shared.txt").expect("path");
    storage
        .create_exclusive(&object_path, b"cached")
        .expect("seed object");
    let seeded_counts = storage.counts();

    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, KEY)]);
    let request = make_request(KEY, scope());
    let first_permit = || {
        evaluate_concealment_acl(input(
            &request,
            &roster,
            &policy,
            b"src/shared.txt",
            b"objects/src/shared.txt",
        ))
        .expect("authorized first tenant")
    };
    let permit = first_permit();

    let mut cache = ScopedExistenceCache::default();
    cache
        .probe_metadata(permit, &mut storage)
        .expect("first cache fill");
    assert_eq!(cache.probe_count(), 1);
    assert_eq!(cache.hit_count(), 0);
    assert_eq!(cache.len(), 1);
    assert_eq!(storage.counts().stat, seeded_counts.stat + 1);
    cache
        .probe_metadata(first_permit(), &mut storage)
        .expect("second cache hit");
    assert_eq!(cache.probe_count(), 2);
    assert_eq!(cache.hit_count(), 1);
    assert_eq!(
        storage.counts().stat,
        seeded_counts.stat + 1,
        "scoped cache hit must not repeat the storage probe"
    );

    let mut other_scope = scope();
    other_scope.domain = [9; 16];
    let mut other_policy = base_policy();
    other_policy.domain = [9; 16];
    let other_request = make_request(KEY, other_scope);
    let mut other_input = input(
        &other_request,
        &roster,
        &other_policy,
        b"src/shared.txt",
        b"objects/src/shared.txt",
    );
    other_input.scope = other_scope;
    let other_permit = evaluate_concealment_acl(other_input).expect("authorized second tenant");
    cache
        .probe_metadata(other_permit, &mut storage)
        .expect("second tenant cache fill");
    assert_eq!(cache.probe_count(), 3);
    assert_eq!(
        cache.hit_count(),
        1,
        "same storage object name in another domain must not hit the first tenant's entry"
    );
    assert_eq!(storage.counts().stat, seeded_counts.stat + 2);

    let before_forbidden = storage.counts();
    let cache_before = (cache.probe_count(), cache.hit_count());
    concealed_error(evaluate_concealment_acl(input(
        &request,
        &roster,
        &policy,
        b"other/shared.txt",
        b"objects/src/shared.txt",
    )));
    assert_counts_unchanged(before_forbidden, storage.counts());
    assert_eq!(
        (cache.probe_count(), cache.hit_count()),
        cache_before,
        "forbidden evaluation must not probe even the cache"
    );

    let mut restarted = ScopedExistenceCache::default();
    restarted
        .probe_metadata(first_permit(), &mut storage)
        .expect("post-restart probe");
    assert_eq!(restarted.hit_count(), 0);
    assert_eq!(
        storage.counts().stat,
        seeded_counts.stat + 3,
        "restart has no durable positive existence cache to reuse"
    );
}

#[test]
fn atc18_acl_mutants_fail_exactly_before_any_storage_probe() {
    let mut storage = SimStorageFs::new();
    let object_path = StoragePath::parse(b"objects/src/secret.txt").expect("path");
    storage
        .create_exclusive(&object_path, b"secret-bytes")
        .expect("seed object");
    let before = storage.counts();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, KEY)]);
    let request = make_request(KEY, scope());

    let wrong_target = concealed_error(evaluate_concealment_acl(input(
        &request,
        &roster,
        &policy,
        b"other/secret.txt",
        b"objects/src/secret.txt",
    )));
    assert_counts_unchanged(before, storage.counts());

    let unknown_roster = make_roster(Vec::new());
    let unknown = concealed_error(evaluate_concealment_acl(input(
        &request,
        &unknown_roster,
        &policy,
        b"src/secret.txt",
        b"objects/src/secret.txt",
    )));
    assert_eq!(unknown, wrong_target);
    assert_counts_unchanged(before, storage.counts());

    let mut inactive_facts = facts(ACCOUNT, KEY);
    inactive_facts.active = false;
    let inactive_roster = make_roster(vec![inactive_facts]);
    assert_eq!(
        concealed_error(evaluate_concealment_acl(input(
            &request,
            &inactive_roster,
            &policy,
            b"src/secret.txt",
            b"objects/src/secret.txt",
        ))),
        wrong_target
    );
    assert_counts_unchanged(before, storage.counts());

    let mut expired_facts = facts(ACCOUNT, KEY);
    expired_facts.not_after_ms = 20;
    let expired_roster = make_roster(vec![expired_facts]);
    assert_eq!(
        concealed_error(evaluate_concealment_acl(input(
            &request,
            &expired_roster,
            &policy,
            b"src/secret.txt",
            b"objects/src/secret.txt",
        ))),
        wrong_target
    );

    let mut wrong_scope_request = request.clone();
    wrong_scope_request.ctx.repo = Some([9; 16]);
    assert_eq!(
        concealed_error(evaluate_concealment_acl(input(
            &wrong_scope_request,
            &roster,
            &policy,
            b"src/secret.txt",
            b"objects/src/secret.txt",
        ))),
        wrong_target
    );

    let mut wrong_policy = base_policy();
    wrong_policy.repo = Some([9; 16]);
    assert_eq!(
        concealed_error(evaluate_concealment_acl(input(
            &request,
            &roster,
            &wrong_policy,
            b"src/secret.txt",
            b"objects/src/secret.txt",
        ))),
        wrong_target
    );

    let deny_policy = policy_with(vec![
        grant(ACCOUNT, b"src/**", 1),
        grant(ACCOUNT, b"src/secret.txt", 2),
        Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        },
    ]);
    assert_eq!(
        concealed_error(evaluate_concealment_acl(input(
            &request,
            &roster,
            &deny_policy,
            b"src/secret.txt",
            b"objects/src/secret.txt",
        ))),
        wrong_target
    );
    assert_counts_unchanged(before, storage.counts());
    assert_eq!(
        storage.file_bytes(&object_path),
        Some(b"secret-bytes".as_slice()),
        "refusals must leave stored bytes unchanged"
    );
}

#[test]
fn atc18_malformed_inputs_and_invalid_policy_have_exact_nonconcealed_positions() {
    let storage = SimStorageFs::new();
    let before = storage.counts();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, KEY)]);
    let request = make_request(KEY, scope());

    for (target, position) in [
        (&b""[..], 0),
        (b"../up", 1),
        (b"src//secret.txt", 4),
        (b"src/.git/config", 4),
        (b"src/bad\\name", 7),
    ] {
        let error = evaluate_concealment_acl(input(
            &request,
            &roster,
            &policy,
            target,
            b"objects/src/secret.txt",
        ))
        .expect_err("malformed target must refuse");
        assert_eq!(error.kind(), ConcealmentAclErrorKind::MalformedInput);
        assert_eq!(error.position(), position, "target {target:?}");
        assert_eq!(error.http_status(), CONCEALMENT_ACL_MALFORMED_STATUS);
        assert_counts_unchanged(before, storage.counts());
    }

    let mut bad_purpose = input(
        &request,
        &roster,
        &policy,
        b"src/secret.txt",
        b"objects/src/secret.txt",
    );
    bad_purpose.purpose = PURPOSE_LAND | 2;
    let error = evaluate_concealment_acl(bad_purpose).expect_err("multi-bit purpose");
    assert_eq!(error.kind(), ConcealmentAclErrorKind::MalformedInput);
    assert_eq!(error.position(), 0);

    let mut bad_window = input(
        &request,
        &roster,
        &policy,
        b"src/secret.txt",
        b"objects/src/secret.txt",
    );
    bad_window.window = AcceptanceWindow {
        lower_ms: 21,
        upper_ms: 20,
    };
    let error = evaluate_concealment_acl(bad_window).expect_err("inverted window");
    assert_eq!(error.kind(), ConcealmentAclErrorKind::MalformedInput);
    assert_eq!(error.position(), 0);

    let mut root_path = input(
        &request,
        &roster,
        &policy,
        b"src/secret.txt",
        b"objects/src/secret.txt",
    );
    root_path.storage_path = StoragePath::root();
    let error = evaluate_concealment_acl(root_path).expect_err("root storage path");
    assert_eq!(error.kind(), ConcealmentAclErrorKind::MalformedInput);
    assert_eq!(error.position(), 0);

    let mut invalid_policy = base_policy();
    invalid_policy.update_threshold = 3;
    let encoded = invalid_policy.encode().expect("typed policy encodes");
    let expected = Policy::decode(&encoded)
        .expect_err("typed policy is canonically invalid")
        .offset;
    let error = evaluate_concealment_acl(input(
        &request,
        &roster,
        &invalid_policy,
        b"src/secret.txt",
        b"objects/src/secret.txt",
    ))
    .expect_err("invalid policy");
    assert_eq!(error.kind(), ConcealmentAclErrorKind::InvalidPolicy);
    assert_eq!(error.position(), expected);
    assert_eq!(error.http_status(), CONCEALMENT_ACL_INVALID_POLICY_STATUS);
    assert_counts_unchanged(before, storage.counts());
}

#[test]
fn atc18_nonexistence_storage_failures_are_not_overconcealed() {
    let mut storage = SimStorageFs::new();
    let object_path = StoragePath::parse(b"objects/src/secret.txt").expect("path");
    storage
        .create_exclusive(&object_path, b"secret-bytes")
        .expect("seed object");
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, KEY)]);
    let request = make_request(KEY, scope());
    let permit = evaluate_concealment_acl(input(
        &request,
        &roster,
        &policy,
        b"src/secret.txt",
        b"objects/src/secret.txt",
    ))
    .expect("authorized target");

    storage.inject_failure(SimStorageOperation::Stat, StorageFailure::Corrupted);
    let error = permit
        .probe_metadata(&mut storage)
        .expect_err("corruption is an availability/integrity failure");
    assert_eq!(error.kind(), ConcealmentAclErrorKind::Storage);
    assert_eq!(error.position(), 0);
    assert_eq!(error.storage_failure(), Some(StorageFailure::Corrupted));
    assert_eq!(error.http_status(), CONCEALMENT_ACL_STORAGE_STATUS);
    assert_ne!(error.kind(), ConcealmentAclErrorKind::Concealed);
}

#[test]
fn atc08_authorized_signers_on_one_account_have_separate_cache_entries() {
    let mut storage = SimStorageFs::new();
    let path = StoragePath::parse(b"objects/src/secret.txt").expect("path");
    storage.create_exclusive(&path, b"secret").expect("seed");
    let policy = base_policy();
    let second = [0x32; 48];
    let roster = make_roster(vec![facts(ACCOUNT, KEY), facts(ACCOUNT, second)]);
    let mut cache = ScopedExistenceCache::default();
    for key in [KEY, second, KEY, second] {
        let request = make_request(key, scope());
        let permit = evaluate_concealment_acl(input(
            &request,
            &roster,
            &policy,
            b"src/secret.txt",
            b"objects/src/secret.txt",
        ))
        .expect("authorized signer");
        cache.probe_metadata(permit, &mut storage).expect("probe");
    }
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.hit_count(), 2);
    assert_eq!(storage.counts().stat, 2);
}

#[test]
fn atc18_mismatched_storage_identity_never_probes_storage() {
    let mut storage = SimStorageFs::new();
    let path = StoragePath::parse(b"objects/private/secret.txt").expect("path");
    storage.create_exclusive(&path, b"secret").expect("seed");
    let before = storage.counts();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, KEY)]);
    let request = make_request(KEY, scope());
    concealed_error(evaluate_concealment_acl(input(
        &request,
        &roster,
        &policy,
        b"src/secret.txt",
        b"objects/private/secret.txt",
    )));
    assert_counts_unchanged(before, storage.counts());
}

#[test]
fn atc08_concealed_error_public_mapping_is_uniform_403_action_forbidden() {
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, KEY)]);
    let request = make_request(KEY, scope());
    let forbidden = concealed_error(evaluate_concealment_acl(input(
        &request,
        &roster,
        &policy,
        b"other/secret.txt",
        b"objects/src/secret.txt",
    )));
    let mismatched_identity = concealed_error(evaluate_concealment_acl(input(
        &request,
        &roster,
        &policy,
        b"src/secret.txt",
        b"objects/private/secret.txt",
    )));

    let first = map_concealment_acl_error(&forbidden);
    let second = map_concealment_acl_error(&mismatched_identity);
    assert_eq!(first, second);
    assert_eq!(first.http_status(), 403);
    assert_eq!(first.code(), PUBLIC_ACTION_FORBIDDEN_CODE);
    assert_eq!(first.authenticate_challenge(), None);
    assert_eq!(first.body_bytes(), br#"{"code":"ERR_ACTION_FORBIDDEN"}"#);
}

#[test]
fn atc08_authentication_failure_mapping_is_uniform_401_and_distinct_from_concealed_403() {
    let errors = [
        RequestAuthError::UnknownChallenge,
        RequestAuthError::ChallengeExpired,
        RequestAuthError::EarlyData,
        RequestAuthError::BindingMismatch("route"),
        RequestAuthError::TokenConsumed,
        RequestAuthError::NonceReused,
    ];
    let first = map_request_auth_error(&errors[0]);
    for error in &errors[1..] {
        assert_eq!(map_request_auth_error(error), first);
    }
    assert_eq!(first.http_status(), 401);
    assert_eq!(first.code(), PUBLIC_AUTH_ERROR_CODE);
    assert_eq!(
        first.authenticate_challenge(),
        Some((PUBLIC_AUTHENTICATE_HEADER, PUBLIC_AUTHENTICATE_VALUE))
    );
    assert_eq!(first.body_bytes(), br#"{"code":"ERR_AUTH_SIGNATURE"}"#);

    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, KEY)]);
    let request = make_request(KEY, scope());
    let concealed = concealed_error(evaluate_concealment_acl(input(
        &request,
        &roster,
        &policy,
        b"other/secret.txt",
        b"objects/src/secret.txt",
    )));
    let concealed = map_concealment_acl_error(&concealed);
    assert_eq!(concealed.http_status(), 403);
    assert_ne!(concealed.body_bytes(), first.body_bytes());
    assert_eq!(concealed.authenticate_challenge(), None);
}
