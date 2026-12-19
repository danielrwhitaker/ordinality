use super::*;
use crate::config::{Profile, ProfileSet};
use crate::rec_codec::{testenc as e, HashAlg};
use crate::signer_roster::Operator;

fn strict_pk(fill: u8) -> Vec<u8> {
    [e::b(b"ML-DSA-87"), e::b(&vec![fill; 2592])].concat()
}

fn composite_pk(pq: u8, trad: u8) -> Vec<u8> {
    let public = [vec![pq; 2592], vec![trad; 97]].concat();
    [e::b(b"id-MLDSA87-ECDSA-P384-SHA512"), e::b(&public)].concat()
}

fn op(id: u8, notes: &[&[u8]], strict_fill: u8, monitor: Vec<u8>) -> Operator {
    Operator {
        id: [id; 16],
        note_keys: notes.iter().map(|note| note.to_vec()).collect(),
        strict_pk: Some(strict_pk(strict_fill)),
        monitor_pk: monitor,
    }
}

fn roster(epoch: u64, op4_strict_fill: u8) -> Roster {
    Roster {
        log: LOG,
        origin: ORIGIN.to_vec(),
        epoch,
        f: 1,
        q: 3,
        operators: vec![
            op(1, &[b"n1+aaaa"], 1, composite_pk(11, 11)),
            op(2, &[b"n2+bbbb"], 2, composite_pk(12, 12)),
            op(3, &[b"n3+cccc", b"n3+dddd"], 3, strict_pk(13)),
            op(4, &[b"n4+eeee"], op4_strict_fill, composite_pk(14, 14)),
        ],
    }
}

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL: [u8; 16] = [2; 16];
const REPO: [u8; 16] = [3; 16];
const TEAM: [u8; 16] = [9; 16];
const LOG: [u8; 16] = [7; 16];
const TARGET: &[u8] = b"target-alpha";
const ORIGIN: &[u8] = b"log.example/roster";
const PUBLISHER: &[u8] = b"pub+zzzz";
const SIGNER: [u8; 48] = [77; 48];
const SIGNER_IDS: [[u8; 48]; 1] = [SIGNER];
const POLICY_ID: [u8; 48] = [31; 48];

fn policy(fill: u8, epoch: u64) -> RosterPolicyPin {
    RosterPolicyPin {
        policy_id: POLICY_ID,
        digest: [fill; 48],
        epoch,
    }
}

fn pins(policy: RosterPolicyPin) -> RosterScopePins<'static> {
    RosterScopePins {
        profiles: ProfileSet::all(),
        authority_domain: DOMAIN,
        journal: JOURNAL,
        repository: REPO,
        team: TEAM,
        target: TARGET,
        publication_log: LOG,
        origin: ORIGIN,
        policy,
        policy_signer_key_ids: &SIGNER_IDS,
        witness_publisher_note_key: PUBLISHER,
    }
}

fn header() -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![SIGNER],
        profile_offset: 0,
    }
}

fn root(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn valid_transition(
    prior: &VerifiedRosterEpoch,
    next_roster_bytes: &[u8],
    successor_policy_epoch: u64,
) -> RosterTransition {
    let cut_size = prior.roster.epoch.saturating_add(11);
    RosterTransition {
        header: header(),
        ctx: Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: Some(REPO),
            target_log: LOG,
            policy_epoch: successor_policy_epoch,
        },
        team: TEAM,
        target: TARGET.to_vec(),
        publication_log: LOG,
        origin: ORIGIN.to_vec(),
        prior_policy_digest: prior.policy.digest,
        from_epoch: prior.roster.epoch,
        from_roster: prior.roster_digest,
        previous_transition: prior.transition_id,
        to_epoch: prior.roster.epoch.saturating_add(1),
        to_roster: sha384(next_roster_bytes),
        next_roster_bytes: next_roster_bytes.to_vec(),
        last_old_size: cut_size,
        last_old_root: root(90u8.saturating_add(prior.roster.epoch as u8)),
        last_old_receipt: [80u8.saturating_add(prior.roster.epoch as u8); 48],
    }
}

fn package_bytes(transition: &RosterTransition) -> Vec<u8> {
    SignedTransitionPackage {
        transition: transition.clone(),
        payload_bytes: transition.encode().unwrap(),
        signature_algorithm: b"ML-DSA-87".to_vec(),
        signature: b"valid signature".to_vec(),
        authority_evidence: b"authority".to_vec(),
        policy_commit_evidence: b"policy".to_vec(),
        positions: PackagePositions {
            payload: 0,
            signature_algorithm: 0,
            signature: 0,
            authority_evidence: 0,
            policy_commit_evidence: 0,
        },
    }
    .encode()
    .unwrap()
}

fn facts(
    transition: &RosterTransition,
    prior_policy: RosterPolicyPin,
    successor_policy: RosterPolicyPin,
    transition_id: [u8; 48],
) -> (PriorAuthorityFacts, PolicyCommitFacts) {
    let scope = RosterEpochScope {
        authority_domain: DOMAIN,
        journal: JOURNAL,
        repository: REPO,
        team: TEAM,
        target: TARGET.to_vec(),
        publication_log: LOG,
        origin: ORIGIN.to_vec(),
    };
    let cut = RosterTransitionCut {
        last_old_size: transition.last_old_size,
        last_old_root: transition.last_old_root.clone(),
        last_old_receipt: transition.last_old_receipt,
    };
    (
        PriorAuthorityFacts {
            scope: scope.clone(),
            policy: prior_policy,
            from_epoch: transition.from_epoch,
            from_roster: transition.from_roster,
            previous_transition: transition.previous_transition,
            cut: cut.clone(),
            signer_key_ids: vec![SIGNER],
        },
        PolicyCommitFacts {
            scope,
            prior_policy,
            successor_policy,
            transition_id,
            to_roster: transition.to_roster,
            cut,
        },
    )
}

struct FixedVerifier {
    authority: Option<PriorAuthorityFacts>,
    commit: Option<PolicyCommitFacts>,
    signature_valid: bool,
}

impl RosterTransitionVerifier for FixedVerifier {
    fn verify_transition_signature(
        &self,
        header: &SignedHeader,
        _payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool {
        self.signature_valid
            && signature_algorithm == header.algorithm
            && signature == b"valid signature"
    }

    fn authority_facts(
        &self,
        _transition: &RosterTransition,
        evidence: &[u8],
    ) -> Option<PriorAuthorityFacts> {
        (evidence == b"authority")
            .then(|| self.authority.clone())
            .flatten()
    }

    fn policy_commit_facts(
        &self,
        _transition: &RosterTransition,
        _transition_id: &[u8; 48],
        evidence: &[u8],
    ) -> Option<PolicyCommitFacts> {
        (evidence == b"policy")
            .then(|| self.commit.clone())
            .flatten()
    }
}

fn verifier_for(
    transition: &RosterTransition,
    prior_policy: RosterPolicyPin,
    successor_policy: RosterPolicyPin,
) -> FixedVerifier {
    let transition_id = RosterTransition::transition_id(&transition.encode().unwrap());
    let (authority, commit) = facts(transition, prior_policy, successor_policy, transition_id);
    FixedVerifier {
        authority: Some(authority),
        commit: Some(commit),
        signature_valid: true,
    }
}

fn genesis() -> (VerifiedRosterEpoch, Vec<u8>, RosterScopePins<'static>) {
    let bytes = roster(0, 4).encode().unwrap();
    let pins = pins(policy(40, 7));
    let genesis = VerifiedRosterEpoch::genesis(&bytes, &pins).unwrap();
    (genesis, bytes, pins)
}

fn first_transition() -> (
    VerifiedRosterEpoch,
    VerifiedRosterEpoch,
    RosterTransition,
    RosterScopePins<'static>,
    RosterScopePins<'static>,
) {
    let (prior, _, pins0) = genesis();
    let next_bytes = roster(1, 104).encode().unwrap();
    let transition = valid_transition(&prior, &next_bytes, 8);
    let package = package_bytes(&transition);
    let verifier = verifier_for(&transition, pins0.policy, policy(41, 8));
    let next = prior
        .verify_transition(&package, &pins0, &verifier)
        .unwrap();
    let pins1 = pins(policy(41, 8));
    (prior, next, transition, pins0, pins1)
}

fn expect(
    result: Result<VerifiedRosterEpoch, RosterTransitionError>,
    kind: RecordErrorKind,
    field: &str,
) -> usize {
    let error = result.unwrap_err();
    assert_eq!(error.kind, kind, "{error}");
    assert_eq!(error.field, field, "{error}");
    error.offset
}

#[test]
fn m7_roster_transition_positive_chain_exposes_continuity_and_pin() {
    let (_genesis, first, first_transition, _pins0, pins1) = first_transition();
    assert_eq!(first.roster.epoch, 1);
    assert_eq!(
        first.transition_id,
        sha384(&first_transition.encode().unwrap())
    );
    assert_eq!(first.continuity_floor, first_transition.last_old_size);
    assert_eq!(
        first.prior_quorum.as_ref().unwrap().operators,
        vec![[1; 16], [2; 16], [3; 16], [4; 16]]
    );
    assert!(first.is_retired_key(&strict_pk(4)));
    let pin = WitnessRosterPin {
        digest: first.roster_digest,
        epoch: 1,
        q: 3,
        f: 1,
        operators: vec![[1; 16], [2; 16], [3; 16], [4; 16]]
            .into_iter()
            .collect(),
    };
    assert_eq!(verify_witness_roster_pin(&pin, &first), Ok(()));

    let second_bytes = roster(2, 104).encode().unwrap();
    let transition2 = valid_transition(&first, &second_bytes, 9);
    let package2 = package_bytes(&transition2);
    let verifier2 = verifier_for(&transition2, pins1.policy, policy(42, 9));
    let second = first
        .verify_transition(&package2, &pins1, &verifier2)
        .unwrap();
    assert_eq!(second.roster.epoch, 2);
    assert_eq!(second.transitions_since_anchor, 2);
    assert_ne!(second.transition_id, first.transition_id);
    assert_eq!(second.prior_quorum.as_ref().unwrap().q, 3);
}

#[test]
fn m7_roster_transition_nonzero_genesis_and_naked_nonzero_pin_are_refused() {
    let bytes = roster(1, 4).encode().unwrap();
    let pins = pins(policy(40, 7));
    let error = VerifiedRosterEpoch::genesis(&bytes, &pins).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::InvalidValue);
    assert_eq!(error.field, "roster.epoch");

    let (genesis, genesis_bytes, _) = genesis();
    let pin = WitnessRosterPin {
        digest: sha384(&genesis_bytes),
        epoch: 1,
        q: 3,
        f: 1,
        operators: vec![[1; 16], [2; 16], [3; 16], [4; 16]]
            .into_iter()
            .collect(),
    };
    let error = verify_witness_roster_pin(&pin, &genesis).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::InvalidValue);
    assert_eq!(error.field, "rosterEpoch");
}

#[test]
fn m7_roster_transition_gap_overflow_and_fork_are_refused() {
    let (prior, _, pins0) = genesis();
    let next_bytes = roster(1, 104).encode().unwrap();

    let mut gap = valid_transition(&prior, &next_bytes, 8);
    gap.from_epoch = 4;
    gap.to_epoch = 5;
    let verifier = verifier_for(&gap, pins0.policy, policy(41, 8));
    let error = expect(
        prior.verify_transition(&package_bytes(&gap), &pins0, &verifier),
        RecordErrorKind::MonotonicityViolation,
        "fromEpoch",
    );
    assert!(error > 0);

    let mut overflow = valid_transition(&prior, &next_bytes, 8);
    overflow.from_epoch = u64::MAX;
    overflow.to_epoch = 0;
    let verifier = verifier_for(&overflow, pins0.policy, policy(41, 8));
    expect(
        prior.verify_transition(&package_bytes(&overflow), &pins0, &verifier),
        RecordErrorKind::MonotonicityViolation,
        "toEpoch",
    );

    let mut fork = valid_transition(&prior, &next_bytes, 8);
    fork.previous_transition = [9; 48];
    let verifier = verifier_for(&fork, pins0.policy, policy(41, 8));
    expect(
        prior.verify_transition(&package_bytes(&fork), &pins0, &verifier),
        RecordErrorKind::ScopeMismatch,
        "previousTransition",
    );
}

#[test]
fn m7_roster_transition_digest_scope_and_signature_binding_fail_closed() {
    let (prior, _, pins0) = genesis();
    let next_bytes = roster(1, 104).encode().unwrap();

    let mut digest = valid_transition(&prior, &next_bytes, 8);
    digest.to_roster = [6; 48];
    let verifier = verifier_for(&digest, pins0.policy, policy(41, 8));
    expect(
        prior.verify_transition(&package_bytes(&digest), &pins0, &verifier),
        RecordErrorKind::ScopeMismatch,
        "toRoster",
    );

    let mut scope_transition = valid_transition(&prior, &next_bytes, 8);
    scope_transition.origin = b"other-origin".to_vec();
    let verifier = verifier_for(&scope_transition, pins0.policy, policy(41, 8));
    expect(
        prior.verify_transition(&package_bytes(&scope_transition), &pins0, &verifier),
        RecordErrorKind::ScopeMismatch,
        "origin",
    );

    let valid = valid_transition(&prior, &next_bytes, 8);
    let mut verifier = verifier_for(&valid, pins0.policy, policy(41, 8));
    verifier.signature_valid = false;
    expect(
        prior.verify_transition(&package_bytes(&valid), &pins0, &verifier),
        RecordErrorKind::NotEnabled,
        "S.signature",
    );
}

#[test]
fn m7_roster_transition_operator_shape_and_retired_key_reintroduction_refuse() {
    let (genesis_epoch, first, _, _, pins1) = first_transition();

    let mut weakened = roster(2, 104);
    weakened.operators[3].id = [5; 16];
    let weakened_bytes = weakened.encode().unwrap();
    let transition = valid_transition(&first, &weakened_bytes, 9);
    let verifier = verifier_for(&transition, pins1.policy, policy(42, 9));
    expect(
        first.verify_transition(&package_bytes(&transition), &pins1, &verifier),
        RecordErrorKind::ScopeMismatch,
        "nextRosterBytes.roster.operator.id",
    );

    let reintroduced = roster(2, 4).encode().unwrap();
    let transition = valid_transition(&first, &reintroduced, 9);
    let verifier = verifier_for(&transition, pins1.policy, policy(42, 9));
    let offset = expect(
        first.verify_transition(&package_bytes(&transition), &pins1, &verifier),
        RecordErrorKind::InvalidValue,
        "nextRosterBytes.roster.retiredKey",
    );
    assert!(offset > 0);
    assert!(!genesis_epoch.roster_bytes.is_empty());
}

#[test]
fn m7_roster_transition_duplicate_key_inside_successor_is_refused_at_key() {
    let (prior, _, pins0) = genesis();
    let mut next_bytes = roster(1, 104).encode().unwrap();
    let old = strict_pk(104);
    let duplicate = strict_pk(3);
    let at = next_bytes
        .windows(old.len())
        .position(|window| window == old.as_slice())
        .unwrap();
    next_bytes.splice(at..at.saturating_add(old.len()), duplicate.iter().copied());
    let transition = valid_transition(&prior, &next_bytes, 8);
    let verifier = verifier_for(&transition, pins0.policy, policy(41, 8));
    expect(
        prior.verify_transition(&package_bytes(&transition), &pins0, &verifier),
        RecordErrorKind::InvalidValue,
        "nextRosterBytes.roster",
    );
}

#[test]
fn m7_roster_transition_evidence_mismatch_and_missing_evidence_fail_closed() {
    let (prior, _, pins0) = genesis();
    let next_bytes = roster(1, 104).encode().unwrap();
    let transition = valid_transition(&prior, &next_bytes, 8);

    let mut verifier = verifier_for(&transition, pins0.policy, policy(41, 8));
    verifier.authority = None;
    expect(
        prior.verify_transition(&package_bytes(&transition), &pins0, &verifier),
        RecordErrorKind::NotEnabled,
        "authorityEvidence",
    );

    let mut verifier = verifier_for(&transition, pins0.policy, policy(41, 8));
    verifier.commit.as_mut().unwrap().to_roster = [8; 48];
    expect(
        prior.verify_transition(&package_bytes(&transition), &pins0, &verifier),
        RecordErrorKind::ScopeMismatch,
        "toRoster",
    );

    let mut verifier = verifier_for(&transition, pins0.policy, policy(41, 8));
    verifier.authority.as_mut().unwrap().cut.last_old_size = 99;
    expect(
        prior.verify_transition(&package_bytes(&transition), &pins0, &verifier),
        RecordErrorKind::ScopeMismatch,
        "lastOldSize",
    );
}

#[test]
fn m7_roster_transition_decoding_is_exact_bounded_and_offsets_are_stable() {
    let (prior, _, _pins0) = genesis();
    let next_bytes = roster(1, 104).encode().unwrap();
    let transition = valid_transition(&prior, &next_bytes, 8);
    let payload = transition.encode().unwrap();
    let mut decoded_transition = RosterTransition::decode(&payload).unwrap();
    decoded_transition.header.profile_offset = 0;
    assert_eq!(decoded_transition, transition);
    assert_eq!(
        RosterTransition::decode(&payload)
            .unwrap()
            .encode()
            .unwrap(),
        payload
    );
    let package = package_bytes(&transition);
    let decoded = SignedTransitionPackage::decode(&package).unwrap();
    assert_eq!(decoded.encode().unwrap(), package);
    assert_eq!(decoded.positions.payload, 4);
    assert_eq!(decoded.transition.target, TARGET);

    let truncated = &package[..package.len().saturating_sub(1)];
    let error = SignedTransitionPackage::decode(truncated).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::Malformed);
    let mut extra = package.clone();
    extra.push(0);
    let error = SignedTransitionPackage::decode(&extra).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::TrailingBytes);
}

#[test]
fn m7_roster_transition_sixty_four_transitions_are_the_path_bound() {
    let (mut state, _, mut current_pins) = genesis();
    let mut strict_fill = 103u8;
    for index in 0..MAX_TRANSITIONS_PER_PATH {
        strict_fill = strict_fill.saturating_add(1);
        let epoch = state.roster.epoch.saturating_add(1);
        let successor_policy = policy(
            41u8.saturating_add(index as u8),
            u64::from(8u8.saturating_add(index as u8)),
        );
        let next_bytes = roster(epoch, strict_fill).encode().unwrap();
        let transition = valid_transition(&state, &next_bytes, successor_policy.epoch);
        let package = package_bytes(&transition);
        let verifier = verifier_for(&transition, current_pins.policy, successor_policy);
        state = state
            .verify_transition(&package, &current_pins, &verifier)
            .unwrap();
        current_pins = pins(successor_policy);
    }
    assert_eq!(state.transitions_since_anchor, MAX_TRANSITIONS_PER_PATH);
    let next_bytes = roster(65, 200).encode().unwrap();
    let transition = valid_transition(&state, &next_bytes, 72);
    let verifier = verifier_for(&transition, current_pins.policy, policy(105, 72));
    expect(
        state.verify_transition(&package_bytes(&transition), &current_pins, &verifier),
        RecordErrorKind::Malformed,
        "chain",
    );
}

fn vector_hex(value: &serde_json::Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index.saturating_add(2)], 16).unwrap())
        .collect()
}

fn vector_array<const N: usize>(value: &serde_json::Value) -> [u8; N] {
    let bytes = vector_hex(value);
    <[u8; N]>::try_from(bytes.as_slice()).unwrap()
}

fn vector_policy(value: &serde_json::Value) -> RosterPolicyPin {
    RosterPolicyPin {
        policy_id: vector_array(&value["policyId"]),
        digest: vector_array(&value["digest"]),
        epoch: value["epoch"].as_u64().unwrap(),
    }
}

fn vector_scope(value: &serde_json::Value) -> RosterEpochScope {
    RosterEpochScope {
        authority_domain: vector_array(&value["authorityDomain"]),
        journal: vector_array(&value["journal"]),
        repository: vector_array(&value["repository"]),
        team: vector_array(&value["team"]),
        target: vector_hex(&value["target"]),
        publication_log: vector_array(&value["publicationLog"]),
        origin: vector_hex(&value["origin"]),
    }
}

fn vector_cut(value: &serde_json::Value) -> RosterTransitionCut {
    let alg = match value["lastOldRoot"]["alg"].as_str().unwrap() {
        "sha384" => HashAlg::Sha384,
        "sha512" => HashAlg::Sha512,
        other => panic!("unknown vector hash algorithm {other}"),
    };
    RosterTransitionCut {
        last_old_size: value["lastOldSize"].as_u64().unwrap(),
        last_old_root: TypedId {
            alg,
            digest: vector_hex(&value["lastOldRoot"]["digest"]),
        },
        last_old_receipt: vector_array(&value["lastOldReceipt"]),
    }
}

fn vector_authority(value: &serde_json::Value) -> Option<PriorAuthorityFacts> {
    if value.is_null() {
        return None;
    }
    Some(PriorAuthorityFacts {
        scope: vector_scope(&value["scope"]),
        policy: vector_policy(&value["policy"]),
        from_epoch: value["fromEpoch"].as_u64().unwrap(),
        from_roster: vector_array(&value["fromRoster"]),
        previous_transition: vector_array(&value["previousTransition"]),
        cut: vector_cut(&value["cut"]),
        signer_key_ids: value["signerKeyIds"]
            .as_array()
            .unwrap()
            .iter()
            .map(vector_array)
            .collect(),
    })
}

fn vector_commit(value: &serde_json::Value) -> Option<PolicyCommitFacts> {
    if value.is_null() {
        return None;
    }
    Some(PolicyCommitFacts {
        scope: vector_scope(&value["scope"]),
        prior_policy: vector_policy(&value["priorPolicy"]),
        successor_policy: vector_policy(&value["successorPolicy"]),
        transition_id: vector_array(&value["transitionId"]),
        to_roster: vector_array(&value["toRoster"]),
        cut: vector_cut(&value["cut"]),
    })
}

fn vector_verifier(value: &serde_json::Value) -> FixedVerifier {
    FixedVerifier {
        authority: vector_authority(&value["authority"]),
        commit: vector_commit(&value["policyCommit"]),
        signature_valid: value["signatureValid"].as_bool().unwrap(),
    }
}

fn vector_kind(name: &str) -> RecordErrorKind {
    match name {
        "UnknownRecord" => RecordErrorKind::UnknownRecord,
        "NotEnabled" => RecordErrorKind::NotEnabled,
        "Truncated" => RecordErrorKind::Truncated,
        "TrailingBytes" => RecordErrorKind::TrailingBytes,
        "Malformed" => RecordErrorKind::Malformed,
        "InvalidValue" => RecordErrorKind::InvalidValue,
        "ScopeMismatch" => RecordErrorKind::ScopeMismatch,
        "MonotonicityViolation" => RecordErrorKind::MonotonicityViolation,
        "Incomplete" => RecordErrorKind::Incomplete,
        other => panic!("unknown vector refusal kind {other}"),
    }
}

#[test]
fn m7_roster_transition_frozen_vectors_agree_with_python_reader() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/m7/roster-transition-vectors");
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("manifest.json")).unwrap())
            .unwrap();
    assert_eq!(
        manifest["schema"].as_str().unwrap(),
        "pqvcs-m7-roster-transition-vectors/v1"
    );
    let global_pins = &manifest["pins"];
    let genesis_bytes =
        std::fs::read(root.join(manifest["genesis"]["rosterFile"].as_str().unwrap())).unwrap();
    let target = vector_hex(&global_pins["target"]);
    let origin = vector_hex(&global_pins["origin"]);
    let publisher = vector_hex(&global_pins["witnessPublisherNoteKey"]);
    let initial_signers: Vec<[u8; 48]> = global_pins["policySignerKeyIds"]
        .as_array()
        .unwrap()
        .iter()
        .map(vector_array)
        .collect();
    let initial_policy = vector_policy(&global_pins["policy"]);
    let initial_pins = RosterScopePins {
        profiles: ProfileSet::all(),
        authority_domain: vector_array(&global_pins["authorityDomain"]),
        journal: vector_array(&global_pins["journal"]),
        repository: vector_array(&global_pins["repository"]),
        team: vector_array(&global_pins["team"]),
        target: &target,
        publication_log: vector_array(&global_pins["publicationLog"]),
        origin: &origin,
        policy: initial_policy,
        policy_signer_key_ids: &initial_signers,
        witness_publisher_note_key: &publisher,
    };
    let genesis = VerifiedRosterEpoch::genesis(&genesis_bytes, &initial_pins).unwrap();
    assert_eq!(
        genesis.roster_digest.to_vec(),
        vector_hex(&manifest["genesis"]["rosterSha384"])
    );
    let mut states = std::collections::HashMap::new();
    states.insert("genesis".to_string(), genesis);

    let cases = manifest["cases"].as_array().unwrap();
    assert!(cases.len() >= 12);
    let mut accepts = 0usize;
    let mut rejects = 0usize;
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let package = std::fs::read(root.join(case["file"].as_str().unwrap())).unwrap();
        if case["expect"]["status"].as_str().unwrap() == "accept" {
            let decoded = SignedTransitionPackage::decode(&package).unwrap();
            assert_eq!(decoded.encode().unwrap(), package, "{id}");
        }
        let signer_ids: Vec<[u8; 48]> = case["policySignerKeyIds"]
            .as_array()
            .unwrap()
            .iter()
            .map(vector_array)
            .collect();
        let mut case_pins = RosterScopePins {
            policy: vector_policy(&case["policy"]),
            policy_signer_key_ids: &signer_ids,
            ..initial_pins.clone()
        };
        if let Some(profiles) = case.get("profiles") {
            let mut selected = Vec::new();
            for profile in profiles.as_array().unwrap() {
                selected.push(match profile.as_str().unwrap() {
                    "strict" => Profile::Strict,
                    "default" => Profile::Default,
                    other => panic!("unknown vector profile {other}"),
                });
            }
            case_pins.profiles = ProfileSet::new(selected).unwrap();
        }
        let verifier = vector_verifier(&case["facts"]);
        let prior = states.get(case["base"].as_str().unwrap()).unwrap();
        let mut prior_state = prior.clone();
        if let Some(count) = case["stateOverride"]["transitionsSinceAnchor"].as_u64() {
            prior_state.transitions_since_anchor = usize::try_from(count).unwrap();
        }
        let result = prior_state.verify_transition(&package, &case_pins, &verifier);
        let expect = &case["expect"];
        match expect["status"].as_str().unwrap() {
            "accept" => {
                accepts = accepts.saturating_add(1);
                let next =
                    result.unwrap_or_else(|error| panic!("{id}: unexpected refusal {error}"));
                assert_eq!(
                    next.transition_id.to_vec(),
                    vector_hex(&expect["transitionId"]),
                    "{id}"
                );
                assert_eq!(
                    next.roster_digest.to_vec(),
                    vector_hex(&expect["toRoster"]),
                    "{id}"
                );
                assert_eq!(
                    sha384(&next.roster_bytes).to_vec(),
                    vector_hex(&expect["rosterSha384"]),
                    "{id}"
                );
                states.insert(id.to_string(), next);
            }
            "reject" => {
                rejects = rejects.saturating_add(1);
                let error = result.unwrap_err();
                assert_eq!(
                    error.kind,
                    vector_kind(expect["kind"].as_str().unwrap()),
                    "{id}"
                );
                assert_eq!(error.field, expect["field"].as_str().unwrap(), "{id}");
                assert_eq!(
                    error.offset,
                    expect["offset"].as_u64().unwrap() as usize,
                    "{id}"
                );
            }
            other => panic!("unknown vector status {other}"),
        }
    }
    assert_eq!(accepts, 3);
    assert_eq!(rejects, cases.len().saturating_sub(accepts));
}
