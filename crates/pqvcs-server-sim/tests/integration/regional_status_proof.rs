use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    put_b, put_id, put_u64, Ctx, HashAlg, SignedHeader, TypedId,
};
use pqvcs_server_identity::action_v2::ActionV2;
use pqvcs_server_identity::authority_event::{self, EventType};
use pqvcs_server_ops::legal_hold_order::{
    EventPrestate, HumanAuthorizationFacts, LegalHoldOrderError, PurgeStatusFacts,
};
use pqvcs_server_ops::redacted::{CapsuleItem, CapsuleVariant, Redacted};
use pqvcs_server_ops::redaction::{CopyRow, Redaction};
use pqvcs_server_proofs::marker_verifier::{
    MarkerVerifierPins, OriginalCommitmentEvidence, WitnessedPayload,
};
use pqvcs_server_proofs::object_role_closure::MarkerSignatureVerifier;
use pqvcs_server_proofs::proof_preimage::NativeHasher;
use pqvcs_server_proofs::regional_status_proof::{
    verify_regional_status_proof, RegionalProofExternalFacts, RegionalStatusAtCut,
    RegionalStatusEvent, RegionalStatusProofError, RegionalStatusProofInput,
    VerifiedRegionalStatusProof,
};
use pqvcs_server_sim_test_support::test_keys::{load_key_pair, TEST_ONLY_STRICT_UNRELATED_KEY};
use pqvcs_wire_test_support::rec_codec as e;

const DOMAIN: [u8; 16] = [0x11; 16];
const JOURNAL_LOG: [u8; 16] = [0x22; 16];
const REPO: [u8; 16] = [0x33; 16];
const TARGET_LOG: [u8; 16] = [0x44; 16];
const REGION: &[u8] = b"eu-west-1";
const POLICY_EPOCH: u64 = 7;
const ORIGINAL_JSEQ: u64 = 10;
const AUTH_JSEQ: u64 = 20;
const CUT_SIZE: u64 = 40;
const SIG_ALG: &[u8] = b"ML-DSA-87";
const VALID_SIG: &[u8] = b"runtime-test-marker-signature";

fn native_hash(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    use aws_lc_rs::digest;
    match alg {
        HashAlg::Sha384 => digest::digest(&digest::SHA384, bytes).as_ref().to_vec(),
        HashAlg::Sha512 => digest::digest(&digest::SHA512, bytes).as_ref().to_vec(),
    }
}

#[derive(Debug)]
struct TestHasher;
impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        Some(native_hash(alg, bytes))
    }
}

static HASHER: TestHasher = TestHasher;
static ACCEPT: AcceptSignatures = AcceptSignatures;

fn typed(bytes: &[u8]) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: native_hash(HashAlg::Sha384, bytes),
    }
}

fn generated_header() -> SignedHeader {
    let pair = load_key_pair(TEST_ONLY_STRICT_UNRELATED_KEY);
    SignedHeader {
        profile: Profile::Strict,
        algorithm: SIG_ALG.to_vec(),
        key_ids: vec![pair.key_id().0],
        profile_offset: 0,
    }
}

#[derive(Debug)]
struct AcceptSignatures;
impl MarkerSignatureVerifier for AcceptSignatures {
    fn verify_marker_signature(
        &self,
        _marker: &Redacted,
        _payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        Some(algorithm == SIG_ALG && signature == VALID_SIG)
    }
}

fn ctx() -> Ctx {
    Ctx {
        domain: DOMAIN,
        journal: JOURNAL_LOG,
        repo: Some(REPO),
        target_log: TARGET_LOG,
        policy_epoch: POLICY_EPOCH,
    }
}

fn pins() -> MarkerVerifierPins<'static> {
    MarkerVerifierPins {
        domain: DOMAIN,
        journal_log: JOURNAL_LOG,
        repo: REPO,
        target_log: TARGET_LOG,
        native_hash: HashAlg::Sha384,
        region: REGION,
        journal_cut_size: CUT_SIZE,
    }
}

fn projection_event(event_type: EventType, seq: u64, subject_payload: &[u8]) -> Vec<u8> {
    let candidate = native_hash(HashAlg::Sha384, subject_payload);
    let zero = [0u8; 48];
    let (expected_head, new_head) = if event_type == EventType::RepoAccepted {
        ([0x71; 48], [0x72; 48])
    } else {
        (zero, zero)
    };
    [
        authority_event::TAG.to_vec(),
        e::u(event_type as u64),
        e::b(&DOMAIN),
        e::u(seq),
        e::b(&[0x70; 48]),
        e::b(&JOURNAL_LOG),
        e::b(&[0x52; 16]),
        e::b(&[0x53; 48]),
        e::b(&candidate),
        e::b(&REPO),
        e::b(&expected_head),
        e::b(&new_head),
        e::u(7),
        e::b(&[0x54; 48]),
        e::u(9),
        e::b(&[0x55; 48]),
        e::b(&[0x56; 48]),
        e::b(&[0x57; 48]),
        e::b(&[0x58; 48]),
        e::b(&[0x59; 48]),
        e::b(&[0x5a; 48]),
        e::u(1234),
    ]
    .concat()
}

fn rows(outcomes: &[(u64, &[u8])]) -> Vec<CopyRow> {
    outcomes
        .iter()
        .enumerate()
        .map(|(index, (outcome, ack))| {
            let fill = 0x10u8 + index as u8;
            CopyRow {
                copy_id: [fill; 16],
                ack_key: [fill; 48],
                outcome: *outcome,
                ack: ack.to_vec(),
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn redaction_payload(
    header: &SignedHeader,
    original: &TypedId,
    generation: u64,
    phase: u64,
    reason: u64,
    seq: u64,
    prev_status_digest: Vec<u8>,
    auth_digest_ref: Vec<u8>,
    copy_rows: Vec<CopyRow>,
) -> Vec<u8> {
    Redaction {
        header: header.clone(),
        ctx: ctx(),
        original: original.clone(),
        original_seq: ORIGINAL_JSEQ,
        generation,
        phase,
        reason,
        region: REGION.to_vec(),
        prev_status_digest,
        auth_digest_ref,
        observed_cut: seq,
        copy_rows,
        phase_offset: 0,
    }
    .encode()
    .unwrap()
}

#[derive(Clone)]
struct EventFixture {
    seq: u64,
    payload: Vec<u8>,
    event: Vec<u8>,
}

impl EventFixture {
    fn redaction(seq: u64, payload: Vec<u8>) -> Self {
        let event = projection_event(EventType::RedactionCommitted, seq, &payload);
        Self {
            seq,
            payload,
            event,
        }
    }

    fn hold(seq: u64, payload: Vec<u8>) -> Self {
        let event = projection_event(EventType::LegalHoldCommitted, seq, &payload);
        Self {
            seq,
            payload,
            event,
        }
    }

    fn witness(&self) -> RegionalStatusEvent<'_> {
        RegionalStatusEvent {
            journal_event: &self.event,
            subject_payload: &self.payload,
            prestate: EventPrestate {
                journal_cut: self.seq,
                policy_epoch: POLICY_EPOCH,
            },
            human_authorization: HumanAuthorizationFacts::all_satisfied(),
            status_evidence: PurgeStatusFacts::all_satisfied(),
        }
    }
}

fn action_payload(header: &SignedHeader, original: &TypedId) -> Vec<u8> {
    ActionV2 {
        signed_header: header.clone(),
        domain: DOMAIN,
        repo_log: TARGET_LOG,
        action_type: 1,
        actor_key: [9; 48],
        device_or_workload: b"device".to_vec(),
        delegation: Vec::new(),
        run: Vec::new(),
        scope: pqvcs_server_identity::action_v2::Scope {
            repo_id: REPO,
            paths: Vec::new(),
        },
        base_index: 0,
        base_entry: Vec::new(),
        inputs: Vec::new(),
        outputs: vec![original.clone()],
        intent: None,
        client_time: 99,
    }
    .encode()
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn marker_and_item(
    header: &SignedHeader,
    original: &TypedId,
    original_header: &TypedId,
    authorization_digest: &[u8],
    generation: u64,
    status: u64,
    reason: u64,
    auth_jseq: u64,
    last_status_jseq: u64,
) -> (Vec<u8>, Vec<u8>) {
    let marker = Redacted {
        header: header.clone(),
        ctx: ctx(),
        original: original.clone(),
        original_jseq: ORIGINAL_JSEQ,
        original_header: original_header.clone(),
        redaction_authorization: TypedId::sha384(authorization_digest.to_vec()),
        tombstone_generation: generation,
        status,
        reason_code: reason,
        region: REGION.to_vec(),
        signer_key_offset: 0,
        original_alg_offset: 0,
    }
    .encode()
    .unwrap();
    let item = CapsuleItem {
        original: original.clone(),
        variant: CapsuleVariant::Marker {
            marker: marker.clone(),
            sig_alg: SIG_ALG.to_vec(),
            sig: VALID_SIG.to_vec(),
            original_jseq: ORIGINAL_JSEQ,
            auth_jseq,
            last_status_jseq,
        },
    }
    .encode()
    .unwrap();
    (marker, item)
}

struct Fixture {
    header: SignedHeader,
    original: TypedId,
    original_header_preimage: Vec<u8>,
    original_header: TypedId,
    action_payload: Vec<u8>,
    original_event: Vec<u8>,
    events: Vec<EventFixture>,
    type12_item: Vec<u8>,
}

impl Fixture {
    fn complete() -> Self {
        let header = generated_header();
        let original = typed(b"regional-status-original-object");
        let original_header_preimage = b"regional-status-original-header".to_vec();
        let original_header = typed(&original_header_preimage);
        let action_payload = action_payload(&header, &original);
        let original_event =
            projection_event(EventType::RepoAccepted, ORIGINAL_JSEQ, &action_payload);

        let initial = rows(&[(0, b""), (0, b"")]);
        let partial = rows(&[(2, b"copy-a-removed"), (5, b"copy-b-unconfirmed")]);
        let complete = rows(&[(2, b"copy-a-removed"), (2, b"copy-b-removed")]);
        let specs = [
            (AUTH_JSEQ, 1u64, initial.clone()),
            (21, 2u64, initial),
            (22, 3u64, partial.clone()),
            (23, 2u64, partial),
            (24, 5u64, complete),
        ];
        let mut events = Vec::new();
        let mut previous = Vec::new();
        let mut authorization_digest = Vec::new();
        for (seq, phase, copy_rows) in specs {
            let auth_ref = if phase == 1 {
                Vec::new()
            } else {
                authorization_digest.clone()
            };
            let payload = redaction_payload(
                &header,
                &original,
                1,
                phase,
                0,
                seq,
                previous.clone(),
                auth_ref,
                copy_rows,
            );
            let digest = native_hash(HashAlg::Sha384, &payload);
            if phase == 1 {
                authorization_digest = digest.clone();
            }
            previous = digest;
            events.push(EventFixture::redaction(seq, payload));
        }
        let (_marker_payload, type12_item) = marker_and_item(
            &header,
            &original,
            &original_header,
            &authorization_digest,
            1,
            3,
            0,
            AUTH_JSEQ,
            24,
        );
        Self {
            header,
            original,
            original_header_preimage,
            original_header,
            action_payload,
            original_event,
            events,
            type12_item,
        }
    }

    fn witnesses(events: &[EventFixture]) -> Vec<RegionalStatusEvent<'_>> {
        events.iter().map(EventFixture::witness).collect()
    }

    fn input<'a>(
        &'a self,
        profiles: &'a ProfileSet,
        events: &'a [RegionalStatusEvent<'a>],
    ) -> RegionalStatusProofInput<'a> {
        RegionalStatusProofInput {
            type12_item: &self.type12_item,
            profiles,
            pins: pins(),
            hasher: &HASHER,
            marker_signatures: &ACCEPT,
            external_facts: RegionalProofExternalFacts::PERMITTED,
            original: Some(OriginalCommitmentEvidence {
                witnessed: WitnessedPayload {
                    journal_event: &self.original_event,
                    subject_payload: &self.action_payload,
                },
                original_header_preimage: Some(&self.original_header_preimage),
            }),
            events,
        }
    }
}

fn verify(
    input: &RegionalStatusProofInput<'_>,
) -> Result<VerifiedRegionalStatusProof, RegionalStatusProofError> {
    verify_regional_status_proof(input)
}

fn legal_hold_payload(
    header: &SignedHeader,
    original: &TypedId,
    hold_id: [u8; 16],
    target_cut: u64,
) -> Vec<u8> {
    let mut out = pqvcs_server_ops::legal_hold::TAG.to_vec();
    header.encode(&mut out).unwrap();
    ctx().encode(&mut out).unwrap();
    put_u64(&mut out, 1);
    put_b(&mut out, &hold_id).unwrap();
    put_b(&mut out, REGION).unwrap();
    put_u64(&mut out, target_cut);
    out.extend_from_slice(&1u32.to_be_bytes());
    put_id(&mut out, original).unwrap();
    put_u64(&mut out, ORIGINAL_JSEQ);
    put_b(&mut out, b"").unwrap();
    out
}

fn complete_input<'a>(
    fixture: &'a Fixture,
    profiles: &'a ProfileSet,
    witnesses: &'a [RegionalStatusEvent<'a>],
) -> RegionalStatusProofInput<'a> {
    fixture.input(profiles, witnesses)
}

// Feature: m4-server-core, Property AT-C03/V-RED: regional status proof binds type-12 marker evidence

#[test]
fn v_red_08_atc03_type12_marker_binds_original_and_tombstone_phases() {
    let fixture = Fixture::complete();
    let witnesses = Fixture::witnesses(&fixture.events);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let input = complete_input(&fixture, &profiles, &witnesses);
    let proof = verify(&input).unwrap();

    assert_eq!(proof.original, fixture.original);
    assert_eq!(proof.generation, 1);
    assert_eq!(proof.latest_phase, 5);
    assert_eq!(proof.status_at_cut, RegionalStatusAtCut::CompleteAtCut);
    assert!(proof.complete_at_cut);
    assert!(!proof.open_hold);
    assert_eq!(proof.verified_events, 5);
    assert!(proof.proof_facts.original_commitment_witnessed);
    assert!(proof.proof_facts.legalhold_permits_status);
    assert!(proof.proof_facts.purge_events_replayed);
    assert_eq!(
        proof.copy_outcomes.values().copied().collect::<Vec<_>>(),
        [2, 2]
    );
}

#[test]
fn v_red_09_type12_raw_content_is_not_privacy_status_proof() {
    let mut fixture = Fixture::complete();
    fixture.type12_item = CapsuleItem {
        original: fixture.original.clone(),
        variant: CapsuleVariant::CasBytes(b"raw object bytes".to_vec()),
    }
    .encode()
    .unwrap();
    let witnesses = Fixture::witnesses(&fixture.events);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let input = complete_input(&fixture, &profiles, &witnesses);

    assert!(matches!(
        verify(&input),
        Err(RegionalStatusProofError::Type12Carrier("rawContent"))
    ));
}

#[test]
fn v_red_10_atc03_missing_tombstone_phase_breaks_the_digest_chain() {
    let fixture = Fixture::complete();
    let events = fixture
        .events
        .iter()
        .filter(|event| event.seq != 22)
        .cloned()
        .collect::<Vec<_>>();
    let witnesses = Fixture::witnesses(&events);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let input = complete_input(&fixture, &profiles, &witnesses);

    assert!(matches!(
        verify(&input),
        Err(RegionalStatusProofError::Ordering(
            LegalHoldOrderError::DigestChainMismatch("prevStatusDigest")
        ))
    ));
}

#[test]
fn v_red_11_wrong_generation_or_open_legalhold_status_is_refused() {
    let mut fixture = Fixture::complete();
    let authorization_digest = native_hash(HashAlg::Sha384, &fixture.events[0].payload);
    let (_, wrong_generation_item) = marker_and_item(
        &fixture.header,
        &fixture.original,
        &fixture.original_header,
        &authorization_digest,
        2,
        3,
        0,
        AUTH_JSEQ,
        24,
    );
    fixture.type12_item = wrong_generation_item;
    let witnesses = Fixture::witnesses(&fixture.events);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let input = complete_input(&fixture, &profiles, &witnesses);
    assert!(matches!(
        verify(&input),
        Err(RegionalStatusProofError::ScopeMismatch(
            "tombstoneGeneration"
        ))
    ));

    let fixture = Fixture::complete();
    let mut events = fixture.events.clone();
    let hold_payload = legal_hold_payload(&fixture.header, &fixture.original, [0x91; 16], 24);
    events.push(EventFixture::hold(25, hold_payload));
    let witnesses = Fixture::witnesses(&events);
    let input = complete_input(&fixture, &profiles, &witnesses);
    assert!(matches!(
        verify(&input),
        Err(RegionalStatusProofError::ScopeMismatch("marker.status"))
    ));
}

#[allow(clippy::too_many_arguments)]
fn add_redaction(
    events: &mut Vec<EventFixture>,
    header: &SignedHeader,
    original: &TypedId,
    generation: u64,
    phase: u64,
    reason: u64,
    seq: u64,
    copy_rows: Vec<CopyRow>,
    previous: Vec<u8>,
    authorization: Vec<u8>,
) -> Vec<u8> {
    let payload = redaction_payload(
        header,
        original,
        generation,
        phase,
        reason,
        seq,
        previous,
        authorization,
        copy_rows,
    );
    let digest = native_hash(HashAlg::Sha384, &payload);
    events.push(EventFixture::redaction(seq, payload));
    digest
}

impl Fixture {
    fn replacement() -> Self {
        let header = generated_header();
        let original = typed(b"regional-status-replacement-original");
        let original_header_preimage = b"regional-status-replacement-header".to_vec();
        let original_header = typed(&original_header_preimage);
        let action_payload = action_payload(&header, &original);
        let original_event =
            projection_event(EventType::RepoAccepted, ORIGINAL_JSEQ, &action_payload);
        let initial = rows(&[(0, b""), (0, b"")]);
        let partial = rows(&[(2, b"old-copy-a-removed"), (5, b"old-copy-b-unknown")]);
        let mut events = Vec::new();
        let a1 = add_redaction(
            &mut events,
            &header,
            &original,
            1,
            1,
            0,
            AUTH_JSEQ,
            initial.clone(),
            Vec::new(),
            Vec::new(),
        );
        let i1 = add_redaction(
            &mut events,
            &header,
            &original,
            1,
            2,
            0,
            21,
            initial.clone(),
            a1.clone(),
            a1.clone(),
        );
        let p1 = add_redaction(
            &mut events,
            &header,
            &original,
            1,
            3,
            0,
            22,
            partial.clone(),
            i1,
            a1.clone(),
        );
        let t1 = add_redaction(
            &mut events,
            &header,
            &original,
            1,
            7,
            4,
            23,
            partial,
            p1,
            a1,
        );
        let a2 = add_redaction(
            &mut events,
            &header,
            &original,
            2,
            1,
            1,
            24,
            initial,
            t1,
            Vec::new(),
        );
        let (_marker_payload, type12_item) =
            marker_and_item(&header, &original, &original_header, &a2, 2, 1, 1, 24, 24);
        Self {
            header,
            original,
            original_header_preimage,
            original_header,
            action_payload,
            original_event,
            events,
            type12_item,
        }
    }
}

#[test]
fn v_red_12_atc03_phase7_replacement_cannot_change_target() {
    let fixture = Fixture::replacement();
    let other = typed(b"not-the-original-object");
    let p1 = native_hash(HashAlg::Sha384, &fixture.events[2].payload);
    let a1 = native_hash(HashAlg::Sha384, &fixture.events[0].payload);
    let wrong_target_phase7 = redaction_payload(
        &fixture.header,
        &other,
        1,
        7,
        4,
        23,
        p1,
        a1,
        rows(&[(2, b"old-copy-a-removed"), (5, b"old-copy-b-unknown")]),
    );
    let mut events = fixture.events.clone();
    events[3] = EventFixture::redaction(23, wrong_target_phase7);
    let witnesses = Fixture::witnesses(&events);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let input = complete_input(&fixture, &profiles, &witnesses);

    assert!(matches!(
        verify(&input),
        Err(RegionalStatusProofError::UnusedInput(
            "redactionEvent.target"
        ))
    ));
}

#[test]
fn v_red_13_atc03_replacement_partial_outcomes_do_not_certify_completion() {
    let fixture = Fixture::replacement();
    let witnesses = Fixture::witnesses(&fixture.events);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let input = complete_input(&fixture, &profiles, &witnesses);
    let proof = verify(&input).unwrap();

    assert_eq!(proof.generation, 2);
    assert_eq!(proof.latest_phase, 1);
    assert_eq!(proof.status_at_cut, RegionalStatusAtCut::Logical);
    assert!(!proof.complete_at_cut);
    assert_eq!(
        proof.copy_outcomes.values().copied().collect::<Vec<_>>(),
        [0, 0]
    );

    let mut completed_only_by_carryover = Fixture::replacement();
    let authorization_digest = native_hash(
        HashAlg::Sha384,
        &completed_only_by_carryover.events[4].payload,
    );
    let (_, item) = marker_and_item(
        &completed_only_by_carryover.header,
        &completed_only_by_carryover.original,
        &completed_only_by_carryover.original_header,
        &authorization_digest,
        2,
        3,
        1,
        24,
        24,
    );
    completed_only_by_carryover.type12_item = item;
    let witnesses = Fixture::witnesses(&completed_only_by_carryover.events);
    let input = complete_input(&completed_only_by_carryover, &profiles, &witnesses);
    assert!(matches!(
        verify(&input),
        Err(RegionalStatusProofError::ScopeMismatch("marker.status"))
    ));
}

#[test]
fn v_red_14_atc03_unconfirmed_copy_is_partial_unknown_not_intent_or_complete() {
    let mut fixture = Fixture::complete();
    fixture.events.truncate(4);
    let authorization_digest = native_hash(HashAlg::Sha384, &fixture.events[0].payload);
    let (_, item) = marker_and_item(
        &fixture.header,
        &fixture.original,
        &fixture.original_header,
        &authorization_digest,
        1,
        4,
        0,
        AUTH_JSEQ,
        23,
    );
    fixture.type12_item = item;
    let witnesses = Fixture::witnesses(&fixture.events);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let input = complete_input(&fixture, &profiles, &witnesses);
    let proof = verify(&input).unwrap();
    assert_eq!(
        proof.status_at_cut,
        RegionalStatusAtCut::PartialUnknownOrCanceled
    );
    assert!(!proof.complete_at_cut);

    let (_, intent_item) = marker_and_item(
        &fixture.header,
        &fixture.original,
        &fixture.original_header,
        &authorization_digest,
        1,
        2,
        0,
        AUTH_JSEQ,
        23,
    );
    fixture.type12_item = intent_item;
    let input = complete_input(&fixture, &profiles, &witnesses);
    assert!(matches!(
        verify(&input),
        Err(RegionalStatusProofError::ScopeMismatch("marker.status"))
    ));
}
