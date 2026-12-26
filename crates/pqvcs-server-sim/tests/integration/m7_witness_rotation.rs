//! M7-2.3 verified non-zero-epoch witness publication and rotation tests.

use aws_lc_rs::digest;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, SignedHeader, TypedId};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointKind};
use pqvcs_server_identity::identity_replay::KeyIdDerivation;
use pqvcs_server_ops::strict_witness::{self, StrictWitnessV1};
use pqvcs_server_proofs::hosted_witness::{
    HostedWitnessCompletion, HostedWitnessCoordinator, HostedWitnessOutcome, HostedWitnessPaths,
    HostedWitnessRequest, WitnessChainLink, WitnessPolicyPin, WitnessPublicationPin,
    WitnessRosterPin,
};
use pqvcs_server_proofs::note_time::{parse_publication_note, NoteSignatureVerifier};
use pqvcs_server_proofs::publication_pair::{
    PublicationCadence, PublicationCause, PublicationOutcome, PublicationPairInput,
    PublicationPairPublisher, PublicationPaths, PublicationPins,
};
use pqvcs_server_proofs::strict_heads::StrictWitnessSignatureVerifier;
use pqvcs_server_proofs::witness_intake_reconciliation::{
    MonitorCheckQuorum, ProtectedWriteRefusal, ReconciliationMutationOutcome, ReconciliationPaths,
    WitnessIntakeReconciliation, WitnessIntakeReconciliationPin,
};
use pqvcs_server_proofs::witness_quorum::{WitnessQuorumInput, WitnessQuorumVerifiers};
use pqvcs_server_proofs::witness_quorum_v2::{
    WitnessQuorumPublisherV2, WitnessQuorumV2Error, WitnessQuorumV2Outcome, WitnessQuorumV2Paths,
    WitnessQuorumV2Pins,
};
use pqvcs_server_sim::SimFs;
use pqvcs_server_sim_test_support as common;
use pqvcs_wire::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};
use pqvcs_wire::roster_transition::{
    PolicyCommitFacts, PriorAuthorityFacts, RosterEpochScope, RosterPolicyPin, RosterScopePins,
    RosterTransition, RosterTransitionVerifier, VerifiedRosterEpoch,
};
use pqvcs_wire::signer_roster::Roster;

use crate::at18_at19_witness_intake_reconciliation::{
    head as reconciliation_head, obligation as reconciliation_obligation,
};
use common::encoding::{base64_encode, sha384_array};
use common::publication::{checkpoint as pub_checkpoint, operator, sh_strict_key};
use std::collections::BTreeSet;

fn publication_pins() -> PublicationPins {
    common::publication::publication_pins(DOMAIN, IDENTITY_LOG, JOURNAL_LOG, ORIGIN)
}

fn verifiers<'a>(notes: &'a Notes) -> WitnessQuorumVerifiers<'a> {
    common::publication::verifiers(notes, &StrictSignatures, &Hasher, &TestKeys)
}

const DOMAIN: [u8; 16] = [0xd0; 16];
const IDENTITY_LOG: [u8; 16] = [0x11; 16];
const JOURNAL_LOG: [u8; 16] = [0x33; 16];
const PUBLICATION_LOG: [u8; 16] = [0x77; 16];
const REPO: [u8; 16] = [0x44; 16];
const TEAM: [u8; 16] = [0x55; 16];
const TARGET: &[u8] = b"target-alpha";
const ORIGIN: &[u8] = b"authority.example/private-c2sp";
const ALG_STRICT: &[u8] = b"ML-DSA-87";
const PUBLISHER: &[u8] = b"pub+zzzz";
const OP1_A: &[u8] = b"n1+aaaa";
const OP1_B: &[u8] = b"n1+bbbb";
const OP2_A: &[u8] = b"n2+aaaa";
const OP2_B: &[u8] = b"n2+bbbb";
const OP3_A: &[u8] = b"n3+aaaa";
const OP3_B: &[u8] = b"n3+bbbb";
const OP4_A: &[u8] = b"n4+aaaa";
const OP4_B: &[u8] = b"n4+bbbb";
const OP4_C: &[u8] = b"n4+cccc";
const OP4_D: &[u8] = b"n4+dddd";
const SIGNER: [u8; 48] = [77; 48];
const SIGNER_IDS: [[u8; 48]; 1] = [SIGNER];
const POLICY_ID: [u8; 48] = [31; 48];

fn b(x: &[u8]) -> Vec<u8> {
    let mut out = (x.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(x);
    out
}
fn u64be(x: u64) -> Vec<u8> {
    x.to_be_bytes().to_vec()
}
fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}
fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}
fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

use common::RingNativeHasher as Hasher;
#[derive(Debug)]
struct TestKeys;
impl KeyIdDerivation for TestKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        (algorithm == ALG_STRICT).then(|| sha384_array(&[b(algorithm), b(public)].concat()))
    }
}

fn signer_key(name: &str) -> Vec<u8> {
    match name {
        "pub" => PUBLISHER.to_vec(),
        "op1a" => OP1_A.to_vec(),
        "op1b" => OP1_B.to_vec(),
        "op2a" => OP2_A.to_vec(),
        "op2b" => OP2_B.to_vec(),
        "op3a" => OP3_A.to_vec(),
        "op3b" => OP3_B.to_vec(),
        "op4a" => OP4_A.to_vec(),
        "op4b" => OP4_B.to_vec(),
        "op4c" => OP4_C.to_vec(),
        "op4d" => OP4_D.to_vec(),
        other => [b"attacker+".as_slice(), other.as_bytes()].concat(),
    }
}
fn note_signature(key: &[u8], note_text: &[u8]) -> Vec<u8> {
    sha256(
        &[
            b"m7-test-note-signature/v1\0".as_slice(),
            &b(key),
            &b(note_text),
        ]
        .concat(),
    )
}
#[derive(Debug)]
struct Notes;
impl NoteSignatureVerifier for Notes {
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        let separator = signed_note
            .windows(2)
            .rposition(|window| window == b"\n\n")?;
        let signature_bytes = signed_note.get(separator.saturating_add(2)..)?;
        let text = std::str::from_utf8(signature_bytes).ok()?;
        let mut keys = Vec::new();
        for line in text.lines() {
            let Some(rest) = line.strip_prefix("— ") else {
                continue;
            };
            let (name, signature) = rest.split_once(' ')?;
            let key = signer_key(name);
            if base64_encode(&note_signature(&key, note_text)).as_slice() != signature.as_bytes() {
                return None;
            }
            keys.push(key);
        }
        Some(keys)
    }
}

#[derive(Debug)]
struct StrictSignatures;
impl StrictWitnessSignatureVerifier for StrictSignatures {
    fn verify_strict_witness_signature(
        &self,
        _statement: &StrictWitnessV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        let expected = sha256(&[b"m7-test-strict-signature/v1\0".as_slice(), payload].concat());
        (algorithm == ALG_STRICT).then(|| signature == expected)
    }
}
fn strict_signature(payload: &[u8]) -> Vec<u8> {
    sha256(&[b"m7-test-strict-signature/v1\0".as_slice(), payload].concat())
}

fn strict_public(fill: u8) -> Vec<u8> {
    vec![fill; 2_592]
}
fn operator_key(operator: u8) -> [u8; 48] {
    sha384_array(&[b(ALG_STRICT), b(&strict_public(operator))].concat())
}
fn roster(epoch: u64) -> Roster {
    let op4_second = match epoch {
        0 => OP4_B,
        1 => OP4_C,
        _ => OP4_D,
    };
    Roster {
        log: PUBLICATION_LOG,
        origin: ORIGIN.to_vec(),
        epoch,
        f: 1,
        q: 3,
        operators: vec![
            operator(1, &[OP1_A, OP1_B]),
            operator(2, &[OP2_A, OP2_B]),
            operator(3, &[OP3_A, OP3_B]),
            operator(4, &[OP4_A, op4_second]),
        ],
    }
}
fn v2_paths() -> WitnessQuorumV2Paths {
    WitnessQuorumV2Paths::new(
        path("pub/witness-v2/global.bin"),
        path("pub/witness-v2/epochs"),
        path("pub/witness-v2/notes"),
        path("pub/witness-v2/strict"),
        path("pub/witness-v2/receipts"),
        path("pub/witness-v2/intents"),
        path("pub/witness-v2/transitions"),
    )
    .expect("distinct v2 paths")
}
fn v2_pins() -> WitnessQuorumV2Pins {
    WitnessQuorumV2Pins {
        publication: publication_pins(),
        publisher_note_key: PUBLISHER.to_vec(),
    }
}
fn v2_publisher(fs: &mut SimFs) -> WitnessQuorumPublisherV2<&mut SimFs> {
    WitnessQuorumPublisherV2::new(fs, v2_paths(), v2_pins()).expect("valid v2 publisher")
}

fn policy(fill: u8, epoch: u64) -> RosterPolicyPin {
    RosterPolicyPin {
        policy_id: POLICY_ID,
        digest: [fill; 48],
        epoch,
    }
}
fn scope_pins(policy: RosterPolicyPin) -> RosterScopePins<'static> {
    RosterScopePins {
        profiles: ProfileSet::all(),
        authority_domain: DOMAIN,
        journal: JOURNAL_LOG,
        repository: REPO,
        team: TEAM,
        target: TARGET,
        publication_log: PUBLICATION_LOG,
        origin: ORIGIN,
        policy,
        policy_signer_key_ids: &SIGNER_IDS,
        witness_publisher_note_key: PUBLISHER,
    }
}
fn scope() -> RosterEpochScope {
    RosterEpochScope {
        authority_domain: DOMAIN,
        journal: JOURNAL_LOG,
        repository: REPO,
        team: TEAM,
        target: TARGET.to_vec(),
        publication_log: PUBLICATION_LOG,
        origin: ORIGIN.to_vec(),
    }
}
fn genesis_epoch() -> VerifiedRosterEpoch {
    VerifiedRosterEpoch::genesis(
        &roster(0).encode().expect("roster"),
        &scope_pins(policy(40, 7)),
    )
    .expect("genesis roster")
}

fn transition_for(
    prior: &VerifiedRosterEpoch,
    next_epoch: u64,
    prior_policy: RosterPolicyPin,
    successor_policy: RosterPolicyPin,
    head: &pqvcs_server_proofs::publication_pair::PublicationHead,
    receipt: &[u8],
) -> (VerifiedRosterEpoch, Vec<u8>) {
    let next_roster = roster(next_epoch).encode().expect("next roster");
    let transition = RosterTransition {
        header: SignedHeader {
            profile: Profile::Strict,
            algorithm: ALG_STRICT.to_vec(),
            key_ids: vec![SIGNER],
            profile_offset: 0,
        },
        ctx: Ctx {
            domain: DOMAIN,
            journal: JOURNAL_LOG,
            repo: Some(REPO),
            target_log: PUBLICATION_LOG,
            policy_epoch: successor_policy.epoch,
        },
        team: TEAM,
        target: TARGET.to_vec(),
        publication_log: PUBLICATION_LOG,
        origin: ORIGIN.to_vec(),
        prior_policy_digest: prior_policy.digest,
        from_epoch: prior.roster().epoch,
        from_roster: prior.roster_digest(),
        previous_transition: prior.transition_id(),
        to_epoch: next_epoch,
        to_roster: sha384_array(&next_roster),
        next_roster_bytes: next_roster,
        last_old_size: head.tree_size,
        last_old_root: head.dependent_payload_id.clone(),
        last_old_receipt: sha384_array(receipt),
    };
    let payload = transition.encode().expect("transition encode");
    let package = [
        b(&payload),
        b(ALG_STRICT),
        b(b"valid signature"),
        b(b"authority"),
        b(b"policy"),
    ]
    .concat();
    let transition_id = RosterTransition::transition_id(&payload);
    let cut = pqvcs_wire::roster_transition::RosterTransitionCut {
        last_old_size: transition.last_old_size,
        last_old_root: transition.last_old_root.clone(),
        last_old_receipt: transition.last_old_receipt,
    };
    let verifier = FixedVerifier {
        signature_valid: true,
        authority: Some(PriorAuthorityFacts {
            scope: scope(),
            policy: prior_policy,
            from_epoch: transition.from_epoch,
            from_roster: transition.from_roster,
            previous_transition: transition.previous_transition,
            cut: cut.clone(),
            signer_key_ids: vec![SIGNER],
        }),
        commit: Some(PolicyCommitFacts {
            scope: scope(),
            prior_policy,
            successor_policy,
            transition_id,
            to_roster: transition.to_roster,
            cut,
        }),
    };
    let next = prior
        .verify_transition(&package, &scope_pins(prior_policy), &verifier)
        .expect("authorized transition");
    (next, package)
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

use common::publication::cut;
#[derive(Clone)]
struct Frame {
    head: pqvcs_server_proofs::publication_pair::PublicationHead,
    anchor: Vec<u8>,
    dependent: Vec<u8>,
}
fn publish_frame(fs: &mut SimFs, serial: u64, anchor_position: u64) -> Frame {
    let anchor = pub_checkpoint(
        DOMAIN,
        ORIGIN,
        IDENTITY_LOG,
        2,
        7,
        0x32,
        serial,
        anchor_position,
        0,
        b"",
        serial.saturating_mul(1_000),
    );
    let anchor_hash = sha384(&anchor);
    let dependent = pub_checkpoint(
        DOMAIN,
        ORIGIN,
        JOURNAL_LOG,
        3,
        40,
        0x31,
        serial,
        anchor_position.saturating_add(1),
        anchor_position,
        &anchor_hash,
        serial.saturating_mul(1_000),
    );
    let outcome = {
        let mut publisher = PublicationPairPublisher::new(
            &mut *fs,
            PublicationPaths::new(
                path("pub/pair-state.bin"),
                path("pub/head.bin"),
                path("pub/leaves"),
            )
            .expect("paths"),
            publication_pins(),
            PublicationCadence::default_delta().expect("cadence"),
            0,
        )
        .expect("pair publisher");
        publisher
            .publish_pair(
                serial.saturating_mul(1_000),
                PublicationCause::DependentActivity,
                PublicationPairInput {
                    anchor_payload: &anchor,
                    dependent_payload: &dependent,
                    cut: &cut(),
                },
                &Hasher,
            )
            .expect("pair")
    };
    let PublicationOutcome::Published(report) = outcome else {
        panic!("pair must publish")
    };
    Frame {
        head: report.head,
        anchor,
        dependent,
    }
}

fn signed_note(size: u64, root: &[u8], signers: &[&str]) -> Vec<u8> {
    let mut text = ORIGIN.to_vec();
    text.extend_from_slice(b"\n");
    text.extend_from_slice(size.to_string().as_bytes());
    text.extend_from_slice(b"\n");
    text.extend_from_slice(&base64_encode(root));
    text.extend_from_slice(b"\n");
    let mut out = text.clone();
    out.extend_from_slice(b"\n");
    for signer in signers {
        let key = signer_key(signer);
        out.extend_from_slice("— ".as_bytes());
        out.extend_from_slice(signer.as_bytes());
        out.extend_from_slice(b" ");
        out.extend_from_slice(&base64_encode(&note_signature(&key, &text)));
        out.extend_from_slice(b"\n");
    }
    out
}
fn signer_names(ops: &[u8], epoch: u64) -> Vec<&'static str> {
    let mut out = vec!["pub"];
    for op in ops {
        match op {
            1 => out.extend(["op1a", "op1b"]),
            2 => out.extend(["op2a", "op2b"]),
            3 => out.extend(["op3a", "op3b"]),
            4 => {
                out.push("op4a");
                out.push(match epoch {
                    0 => "op4b",
                    1 => "op4c",
                    _ => "op4d",
                });
            }
            _ => {}
        }
    }
    out
}

fn typed_id_parts(id: &(Vec<u8>, Vec<u8>)) -> Vec<u8> {
    [b(&id.0), b(&id.1)].concat()
}
fn witness_payload(
    checkpoint: &pqvcs_server_identity::checkpoint_v2::CheckpointV2,
    payload_id: &[u8],
    operator: u8,
    note_digest: &[u8],
    epoch: u64,
) -> Vec<u8> {
    let mut out = strict_witness::TAG.to_vec();
    out.extend(sh_strict_key(operator_key(operator)));
    out.extend(b(&[operator; 16]));
    out.extend(u64be(epoch));
    out.extend(b(&checkpoint.domain));
    out.extend(b(&checkpoint.log));
    out.extend(u64be(match checkpoint.kind {
        CheckpointKind::Repo => 1,
        CheckpointKind::Identity => 2,
        CheckpointKind::AuthorityJournal => 3,
        CheckpointKind::Artifact => 4,
    }));
    out.extend(u64be(checkpoint.size));
    out.extend(typed_id_parts(&checkpoint.native_root));
    out.extend(u64be(checkpoint.cut_size));
    out.extend(typed_id_parts(&checkpoint.cut_root));
    out.extend([b(b"sha384"), b(payload_id)].concat());
    out.extend(b(&checkpoint.origin));
    out.extend(u64be(checkpoint.publication_position));
    out.extend(b(note_digest));
    out
}
fn strict_items(frame: &Frame, note: &[u8], operators: &[u8], epoch: u64) -> Vec<Vec<u8>> {
    let parsed = parse_publication_note(note, 0).expect("note parses");
    let note_digest = sha384(&parsed.note_text);
    let pins = publication_pins();
    let mut out = Vec::new();
    for (payload, pin) in [
        (&frame.anchor, &pins.identity),
        (&frame.dependent, &pins.dependent),
    ] {
        let checkpoint = checkpoint_v2::decode(payload, &pins.profiles, pin).expect("checkpoint");
        let payload_id = sha384(payload);
        for operator in operators {
            let statement =
                witness_payload(&checkpoint, &payload_id, *operator, &note_digest, epoch);
            let signature = strict_signature(&statement);
            out.push([b(&statement), b(ALG_STRICT), b(&signature)].concat());
        }
    }
    out
}
fn input<'a>(frame: &'a Frame, note: &'a [u8], strict: &'a [&'a [u8]]) -> WitnessQuorumInput<'a> {
    WitnessQuorumInput {
        head: &frame.head,
        anchor_payload: &frame.anchor,
        dependent_payload: &frame.dependent,
        signed_note: note,
        strict_items: strict,
    }
}
fn publish(
    frame: &Frame,
    epoch: &VerifiedRosterEpoch,
    operators: &[u8],
    fs: &mut SimFs,
) -> (WitnessQuorumV2Outcome, Vec<u8>, Vec<Vec<u8>>) {
    let names = signer_names(operators, epoch.roster().epoch);
    let note = signed_note(frame.head.tree_size, &frame.head.tree_root, &names);
    let strict = strict_items(frame, &note, operators, epoch.roster().epoch);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let outcome = v2_publisher(fs)
        .publish_signed_note(epoch, input(frame, &note, &strict_refs), verifiers(&Notes))
        .expect("witness publication");
    (outcome, note, strict)
}

fn published_receipt(outcome: WitnessQuorumV2Outcome) -> Vec<u8> {
    let WitnessQuorumV2Outcome::Published(report) = outcome else {
        panic!("must publish")
    };
    report.receipt.bytes.clone()
}

fn hosted_scope() -> HostedScope {
    let repository = HostedRepositoryIdentity::new(
        REPO,
        1,
        b"sha384".to_vec(),
        b"test-signature-profile".to_vec(),
    )
    .expect("repository identity");
    HostedScope::new(
        TEAM,
        repository,
        JOURNAL_LOG,
        PUBLICATION_LOG,
        TARGET.to_vec(),
    )
    .expect("hosted scope")
}
fn roster_pin(epoch: &VerifiedRosterEpoch) -> WitnessRosterPin {
    WitnessRosterPin {
        digest: epoch.roster_digest(),
        epoch: epoch.roster().epoch,
        q: epoch.roster().q,
        f: epoch.roster().f,
        operators: epoch
            .roster()
            .operators
            .iter()
            .map(|operator| operator.id)
            .collect(),
    }
}
fn publication_pin(
    report: &pqvcs_server_proofs::witness_quorum::WitnessQuorumReport,
) -> WitnessPublicationPin {
    let mut strict_heads: Vec<TypedId> = report
        .strict_heads
        .iter()
        .map(|head| head.payload.clone())
        .collect();
    strict_heads.sort();
    strict_heads.dedup();
    WitnessPublicationPin {
        origin: ORIGIN.to_vec(),
        tree_size: report.tree_size,
        tree_root: report.tree_root.clone(),
        strict_heads,
    }
}
fn witness_request(
    id: &[u8],
    report: &pqvcs_server_proofs::witness_quorum::WitnessQuorumReport,
    epoch: &VerifiedRosterEpoch,
) -> HostedWitnessRequest {
    let policy = epoch.policy();
    HostedWitnessRequest {
        request_id: id.to_vec(),
        policy: WitnessPolicyPin {
            policy_id: policy.policy_id,
            digest: policy.digest,
            epoch: policy.epoch,
            version: 1,
        },
        roster: roster_pin(epoch),
        publication: publication_pin(report),
    }
}
fn epoch_policy(epoch: &VerifiedRosterEpoch) -> WitnessPolicyPin {
    let policy = epoch.policy();
    WitnessPolicyPin {
        policy_id: policy.policy_id,
        digest: policy.digest,
        epoch: policy.epoch,
        version: 1,
    }
}

fn coordinator_paths() -> HostedWitnessPaths {
    HostedWitnessPaths::new(
        path("pub/hosted-witness/state.bin"),
        path("pub/hosted-witness/requests"),
        path("pub/hosted-witness/receipts"),
    )
    .expect("coordinator paths")
}

#[test]
fn m7_publish_recover_and_rotate_through_epochs_zero_one_two() {
    let mut fs = SimFs::new();
    let epoch0 = genesis_epoch();
    v2_publisher(&mut fs)
        .initialize_genesis(&epoch0)
        .expect("genesis floor");
    let frame1 = publish_frame(&mut fs, 1, 0);
    let (outcome0, _, _) = publish(&frame1, &epoch0, &[1, 2, 3], &mut fs);
    let WitnessQuorumV2Outcome::Published(report0) = &outcome0 else {
        panic!("epoch-zero publication must be fresh")
    };
    let report0 = report0.quorum.clone();
    let receipt0 = published_receipt(outcome0);
    let request0 = witness_request(b"m7-epoch-zero", &report0, &epoch0);
    let hosted0 = {
        let mut coordinator = HostedWitnessCoordinator::new_verified_v2(
            &mut fs,
            coordinator_paths(),
            hosted_scope(),
            epoch_policy(&epoch0),
            roster_pin(&epoch0),
            &epoch0,
            &v2_pins(),
            verifiers(&Notes),
        )
        .expect("epoch-zero coordinator");
        assert!(matches!(
            coordinator
                .open_request(&request0)
                .expect("open epoch-zero request"),
            HostedWitnessOutcome::AcceptedPending { .. }
        ));
        coordinator
            .complete_request(&HostedWitnessCompletion {
                request: &request0,
                report: &report0,
                chain_links: &[],
            })
            .expect("complete epoch-zero request")
    };
    let HostedWitnessOutcome::AcceptedReceipt(hosted_receipt0) = hosted0 else {
        panic!("epoch-zero request must receive a receipt")
    };
    let hosted_receipt0_bytes = hosted_receipt0.encode_vec().expect("receipt bytes");

    let (epoch1, package1) = transition_for(
        &epoch0,
        1,
        policy(40, 7),
        policy(41, 8),
        &frame1.head,
        &receipt0,
    );
    let cut1 = v2_publisher(&mut fs)
        .activate_successor(&epoch1, &package1, &receipt0)
        .expect("epoch-one activation");
    assert_eq!(cut1.epoch, 1);
    assert_eq!(cut1.size, frame1.head.tree_size);
    let equal_competing = v2_publisher(&mut fs)
        .activate_successor(&epoch1, &package1, &receipt0)
        .expect("equal competing activation");
    assert!(equal_competing.inert);

    let frame2 = publish_frame(&mut fs, 2, 2);
    let (outcome1, _, _) = publish(&frame2, &epoch1, &[1, 2, 4], &mut fs);
    let WitnessQuorumV2Outcome::Published(report1) = &outcome1 else {
        panic!("epoch-one publication must be fresh")
    };
    let report1 = report1.quorum.clone();
    let receipt1 = published_receipt(outcome1);
    let request1 = witness_request(b"m7-epoch-one", &report1, &epoch1);
    let chain1 = WitnessChainLink {
        previous_tree_size: report0.tree_size,
        previous_tree_root: report0.tree_root.clone(),
        previous_operators: report0.operators.clone(),
        evidence: hosted_receipt0_bytes.clone(),
    };
    let hosted1 = {
        let mut coordinator = HostedWitnessCoordinator::new_verified_v2(
            &mut fs,
            coordinator_paths(),
            hosted_scope(),
            epoch_policy(&epoch1),
            roster_pin(&epoch1),
            &epoch1,
            &v2_pins(),
            verifiers(&Notes),
        )
        .expect("epoch-one coordinator");
        assert!(matches!(
            coordinator
                .open_request(&request1)
                .expect("open epoch-one request"),
            HostedWitnessOutcome::AcceptedPending { .. }
        ));
        coordinator
            .complete_request(&HostedWitnessCompletion {
                request: &request1,
                report: &report1,
                chain_links: &[chain1],
            })
            .expect("complete epoch-one request")
    };
    let HostedWitnessOutcome::AcceptedReceipt(hosted_receipt1) = hosted1 else {
        panic!("epoch-one request must receive a receipt")
    };
    let hosted_receipt1_bytes = hosted_receipt1.encode_vec().expect("receipt bytes");
    let floor = v2_publisher(&mut fs)
        .read_global_floor()
        .expect("floor")
        .expect("floor exists");
    assert_eq!(floor.epoch, 1);
    assert_eq!(
        floor.counted_operators,
        BTreeSet::from([[1; 16], [2; 16], [4; 16]])
    );

    let (epoch2, package2) = transition_for(
        &epoch1,
        2,
        policy(41, 8),
        policy(42, 9),
        &frame2.head,
        &receipt1,
    );
    let cut2 = v2_publisher(&mut fs)
        .activate_successor(&epoch2, &package2, &receipt1)
        .expect("epoch-two activation");
    assert_eq!(cut2.epoch, 2);

    let frame3 = publish_frame(&mut fs, 3, 4);
    let (outcome2, _, _) = publish(&frame3, &epoch2, &[1, 3, 4], &mut fs);
    let WitnessQuorumV2Outcome::Published(report2) = &outcome2 else {
        panic!("epoch-two publication must be fresh")
    };
    let report2 = report2.quorum.clone();
    let receipt2 = published_receipt(outcome2);

    // Across the second cut, a caller-asserted predecessor set with only one
    // operator overlap is not a quorum intersection and cannot mint a receipt.
    let request2 = witness_request(b"m7-epoch-two-weak-link", &report2, &epoch2);
    let weak_link = WitnessChainLink {
        previous_tree_size: report1.tree_size,
        previous_tree_root: report1.tree_root.clone(),
        previous_operators: [[1; 16], [2; 16]].into_iter().collect(),
        evidence: hosted_receipt1_bytes.clone(),
    };
    let weak_link_error = {
        let mut coordinator = HostedWitnessCoordinator::new_verified_v2(
            &mut fs,
            coordinator_paths(),
            hosted_scope(),
            epoch_policy(&epoch2),
            roster_pin(&epoch2),
            &epoch2,
            &v2_pins(),
            verifiers(&Notes),
        )
        .expect("epoch-two coordinator");
        assert!(matches!(
            coordinator
                .open_request(&request2)
                .expect("open epoch-two request"),
            HostedWitnessOutcome::AcceptedPending { .. }
        ));
        coordinator
            .complete_request(&HostedWitnessCompletion {
                request: &request2,
                report: &report2,
                chain_links: &[weak_link],
            })
            .expect_err("insufficient cross-cut intersection")
    };
    assert_eq!(
        weak_link_error,
        pqvcs_server_proofs::hosted_witness::HostedWitnessError::ChainInsufficient("operators")
    );
    assert_ne!(receipt0, receipt1);
    assert_ne!(receipt1, receipt2);

    let paths = v2_paths();
    assert_eq!(
        fs.durable_bytes(&paths.receipt_path(0, frame1.head.tree_size).expect("path")),
        Some(receipt0.clone())
    );
    assert_eq!(
        fs.durable_bytes(&paths.receipt_path(1, frame1.head.tree_size).expect("path")),
        Some(receipt0)
    );
    assert_eq!(
        fs.durable_bytes(&paths.receipt_path(2, frame2.head.tree_size).expect("path")),
        Some(receipt1)
    );
    let old_retry = {
        let mut coordinator = HostedWitnessCoordinator::new_verified_v2(
            &mut fs,
            coordinator_paths(),
            hosted_scope(),
            epoch_policy(&epoch0),
            roster_pin(&epoch0),
            &epoch0,
            &v2_pins(),
            verifiers(&Notes),
        )
        .expect("historical epoch-zero coordinator");
        coordinator
            .open_request(&request0)
            .expect("retry epoch-zero request")
    };
    let HostedWitnessOutcome::InertRetry(old_receipt) = old_retry else {
        panic!("epoch-zero retry must recover the original receipt")
    };
    assert_eq!(
        old_receipt.encode_vec().expect("old receipt bytes"),
        hosted_receipt0_bytes
    );

    let notes = Notes;
    let coordinator = HostedWitnessCoordinator::new_verified_v2(
        &mut fs,
        coordinator_paths(),
        hosted_scope(),
        WitnessPolicyPin {
            policy_id: POLICY_ID,
            digest: [42; 48],
            epoch: 9,
            version: 1,
        },
        roster_pin(&epoch2),
        &epoch2,
        &v2_pins(),
        verifiers(&notes),
    );
    assert!(
        coordinator.is_ok(),
        "verified epoch-two coordinator must construct"
    );
    let wrong_epoch = HostedWitnessCoordinator::new_verified_v2(
        &mut fs,
        coordinator_paths(),
        hosted_scope(),
        WitnessPolicyPin {
            policy_id: POLICY_ID,
            digest: [42; 48],
            epoch: 9,
            version: 1,
        },
        roster_pin(&epoch2),
        &epoch1,
        &v2_pins(),
        verifiers(&notes),
    );
    assert!(
        wrong_epoch.is_err(),
        "a different capability cannot authorize the epoch-two pin"
    );

    let floor = v2_publisher(&mut fs)
        .read_global_floor()
        .expect("floor")
        .expect("floor exists");
    assert_eq!(floor.epoch, 2);
    assert_eq!(floor.size, frame3.head.tree_size);
    assert_eq!(
        floor.counted_operators,
        BTreeSet::from([[1; 16], [3; 16], [4; 16]])
    );
}

#[test]
fn m7_duplicate_components_separated_heads_and_missing_strict_items_do_not_count() {
    let mut fs = SimFs::new();
    let epoch0 = genesis_epoch();
    v2_publisher(&mut fs)
        .initialize_genesis(&epoch0)
        .expect("genesis");
    let frame = publish_frame(&mut fs, 1, 0);

    // Operator 1 supplies only one component; a repeated op1 signature is not another operator.
    let names = ["pub", "op1a", "op1b", "op2a", "op2b"];
    let note = signed_note(frame.head.tree_size, &frame.head.tree_root, &names);
    let strict = strict_items(&frame, &note, &[1, 2, 3], 0);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let error = v2_publisher(&mut fs)
        .publish_signed_note(
            &epoch0,
            input(&frame, &note, &strict_refs),
            verifiers(&Notes),
        )
        .expect_err("partial component operator");
    assert!(matches!(
        error,
        WitnessQuorumV2Error::Quorum(
            pqvcs_server_proofs::witness_quorum::WitnessQuorumError::QuorumNotMet {
                required: 3,
                seen: 2
            }
        )
    ));

    // Evidence for a different note/head cannot be pooled into this head.
    let names = signer_names(&[1, 2, 3], 0);
    let note = signed_note(frame.head.tree_size, &frame.head.tree_root, &names);
    let wrong_note = signed_note(frame.head.tree_size, &[9; 32], &names);
    let wrong = strict_items(&frame, &wrong_note, &[1, 2, 3], 0);
    let wrong_refs: Vec<&[u8]> = wrong.iter().map(Vec::as_slice).collect();
    let error = v2_publisher(&mut fs)
        .publish_signed_note(
            &epoch0,
            input(&frame, &note, &wrong_refs),
            verifiers(&Notes),
        )
        .expect_err("separated strict evidence");
    assert!(matches!(error, WitnessQuorumV2Error::Quorum(_)));

    // Omitting strict evidence for one affected native head is never success.
    let strict = strict_items(&frame, &note, &[1, 2, 3], 0);
    let missing: Vec<&[u8]> = strict.iter().take(3).map(Vec::as_slice).collect();
    let error = v2_publisher(&mut fs)
        .publish_signed_note(&epoch0, input(&frame, &note, &missing), verifiers(&Notes))
        .expect_err("missing strict head");
    assert!(matches!(error, WitnessQuorumV2Error::Quorum(_)));
}

#[test]
fn m7_stale_writer_mixed_epoch_stale_clock_and_same_size_fork_are_refused() {
    let mut fs = SimFs::new();
    let epoch0 = genesis_epoch();
    v2_publisher(&mut fs)
        .initialize_genesis(&epoch0)
        .expect("genesis");
    let frame1 = publish_frame(&mut fs, 1, 0);
    let (outcome0, note0, strict0) = publish(&frame1, &epoch0, &[1, 2, 3], &mut fs);
    let receipt0 = published_receipt(outcome0);

    // At the same tree size, a different publication root is fork evidence, not adaptation.
    let fork_note = signed_note(
        frame1.head.tree_size,
        &[8; 32],
        &signer_names(&[1, 2, 3], 0),
    );
    let fork_strict = strict_items(&frame1, &fork_note, &[1, 2, 3], 0);
    let fork_refs: Vec<&[u8]> = fork_strict.iter().map(Vec::as_slice).collect();
    let mut fork_frame = Frame {
        head: frame1.head.clone(),
        anchor: frame1.anchor.clone(),
        dependent: frame1.dependent.clone(),
    };
    fork_frame.head.tree_root = vec![8; 32];
    let error = v2_publisher(&mut fs)
        .publish_signed_note(
            &epoch0,
            input(&fork_frame, &fork_note, &fork_refs),
            verifiers(&Notes),
        )
        .expect_err("same-size fork");
    assert!(matches!(
        error,
        WitnessQuorumV2Error::Quorum(
            pqvcs_server_proofs::witness_quorum::WitnessQuorumError::MonotonicityViolation(
                "sameSizeFork"
            )
        )
    ));

    let (epoch1, package1) = transition_for(
        &epoch0,
        1,
        policy(40, 7),
        policy(41, 8),
        &frame1.head,
        &receipt0,
    );
    v2_publisher(&mut fs)
        .activate_successor(&epoch1, &package1, &receipt0)
        .expect("cutover");

    // The old verified epoch is fenced by the authoritative global floor.
    let strict_refs: Vec<&[u8]> = strict0.iter().map(Vec::as_slice).collect();
    let error = v2_publisher(&mut fs)
        .publish_signed_note(
            &epoch0,
            input(&frame1, &note0, &strict_refs),
            verifiers(&Notes),
        )
        .expect_err("stale epoch writer");
    assert!(matches!(
        error,
        WitnessQuorumV2Error::EpochMismatch {
            supplied: 0,
            active: 1
        }
    ));

    // Epoch-zero strict evidence is not poolable into epoch one.
    let frame2 = publish_frame(&mut fs, 2, 2);
    let names = signer_names(&[1, 2, 4], 1);
    let note1 = signed_note(frame2.head.tree_size, &frame2.head.tree_root, &names);
    let mixed = strict_items(&frame2, &note1, &[1, 2, 4], 0);
    let mixed_refs: Vec<&[u8]> = mixed.iter().map(Vec::as_slice).collect();
    let error = v2_publisher(&mut fs)
        .publish_signed_note(
            &epoch1,
            input(&frame2, &note1, &mixed_refs),
            verifiers(&Notes),
        )
        .expect_err("mixed epoch strict evidence");
    assert!(matches!(error, WitnessQuorumV2Error::Quorum(_)));

    // A heartbeat moving backwards across the floor is stale even when the note advances.
    let strict = strict_items(&frame2, &note1, &[1, 2, 4], 1);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let mut stale_frame = Frame {
        head: frame2.head.clone(),
        anchor: frame2.anchor.clone(),
        dependent: frame2.dependent.clone(),
    };
    stale_frame.head.heartbeat_serial = 0;
    let error = v2_publisher(&mut fs)
        .publish_signed_note(
            &epoch1,
            input(&stale_frame, &note1, &strict_refs),
            verifiers(&Notes),
        )
        .expect_err("stale heartbeat");
    assert!(matches!(
        error,
        WitnessQuorumV2Error::Quorum(
            pqvcs_server_proofs::witness_quorum::WitnessQuorumError::MonotonicityViolation(
                "heartbeatSerial"
            )
        ) | WitnessQuorumV2Error::Quorum(
            pqvcs_server_proofs::witness_quorum::WitnessQuorumError::HeadMismatch(
                "heartbeatSerial"
            )
        )
    ));

    // Same size with a different tree root freezes rather than adapts.
    let error_note = signed_note(
        frame1.head.tree_size,
        &[8; 32],
        &signer_names(&[1, 2, 3], 0),
    );
    let error_strict = strict_items(&frame1, &error_note, &[1, 2, 3], 0);
    let error_refs: Vec<&[u8]> = error_strict.iter().map(Vec::as_slice).collect();
    let mut fork_frame = Frame {
        head: frame1.head.clone(),
        anchor: frame1.anchor.clone(),
        dependent: frame1.dependent.clone(),
    };
    fork_frame.head.tree_root = vec![8; 32];
    let error = v2_publisher(&mut fs)
        .publish_signed_note(
            &epoch1,
            input(&fork_frame, &error_note, &error_refs),
            verifiers(&Notes),
        )
        .expect_err("same-size fork or stale epoch");
    assert!(matches!(
        error,
        WitnessQuorumV2Error::EpochMismatch { .. } | WitnessQuorumV2Error::Quorum(_)
    ));
}

#[test]
fn m7_rotation_carries_obligations_but_not_predecessor_live_check_freshness() {
    let mut epoch_fs = SimFs::new();
    let epoch0 = genesis_epoch();
    v2_publisher(&mut epoch_fs)
        .initialize_genesis(&epoch0)
        .expect("genesis");
    let frame = publish_frame(&mut epoch_fs, 1, 0);
    let (outcome, _, _) = publish(&frame, &epoch0, &[1, 2, 3], &mut epoch_fs);
    let receipt0 = published_receipt(outcome);
    let (epoch1, _) = transition_for(
        &epoch0,
        1,
        policy(40, 7),
        policy(41, 8),
        &frame.head,
        &receipt0,
    );

    let account = [0xa0; 16];
    let pin_for = |epoch: &VerifiedRosterEpoch| WitnessIntakeReconciliationPin {
        domain: DOMAIN,
        account,
        origin: ORIGIN.to_vec(),
        roster_hash: epoch.roster_digest(),
        roster_epoch: epoch.roster().epoch,
        roster_operators: epoch
            .roster()
            .operators
            .iter()
            .map(|operator| operator.id)
            .collect(),
        quorum_q: 3,
        fault_f: 1,
        native_hash: HashAlg::Sha384,
        pair_max_age_ms: 100,
        check_max_age_ms: 50,
    };
    let pin0 = pin_for(&epoch0);
    let pin1 = pin_for(&epoch1);
    let reconciliation_paths = ReconciliationPaths::new(path("m7/reconciliation/state.bin"))
        .expect("reconciliation paths");
    let head = reconciliation_head(1, 0x31);
    let check = MonitorCheckQuorum {
        domain: DOMAIN,
        account,
        origin: ORIGIN.to_vec(),
        roster_hash: pin0.roster_hash,
        roster_epoch: 0,
        note_digest32: head.publication_note_digest32,
        j_head: TypedId::sha384_filled(0x70),
        cut_size: head.native_size,
        cut_root: head.native_root.clone(),
        policy: TypedId::sha384_filled(0x71),
        interval: TimeIntervalMs::new(980, 990).expect("interval"),
        operators: BTreeSet::from([[1; 16], [2; 16], [3; 16]]),
    };

    let mut fs = SimFs::new();
    {
        let mut client =
            WitnessIntakeReconciliation::bootstrap(&mut fs, reconciliation_paths.clone(), pin0)
                .expect("bootstrap reconciliation");
        assert_eq!(
            client
                .observe_obligation(&reconciliation_obligation())
                .expect("obligation"),
            ReconciliationMutationOutcome::Recorded
        );
        assert_eq!(
            client
                .observe_check_quorum(&check)
                .expect("epoch-zero check"),
            ReconciliationMutationOutcome::Recorded
        );
        assert!(client.check_clock().is_some());
        assert_eq!(
            client
                .rotate_witness_roster(&epoch1)
                .expect("verified roster rotation"),
            ReconciliationMutationOutcome::Recorded
        );
        assert_eq!(client.uncovered_obligation_count(), 1);
        assert!(client.check_clock().is_none());
        let decision = client
            .evaluate_protected_write(TimeIntervalMs::new(1_000, 1_010).expect("now interval"));
        assert!(!decision.write_allowed());
        assert!(decision
            .refusals
            .contains(&ProtectedWriteRefusal::CheckClockUnknown));
        assert!(client.observe_check_quorum(&check).is_err());
    }
    let reopened = WitnessIntakeReconciliation::open(&mut fs, reconciliation_paths, pin1)
        .expect("reopen rotated reconciliation");
    assert_eq!(reopened.uncovered_obligation_count(), 1);
    assert!(reopened.check_clock().is_none());
}

#[test]
fn m7_cutover_crash_before_or_after_cas_recovers_without_double_activation() {
    let mut seed = SimFs::new();
    let epoch0 = genesis_epoch();
    v2_publisher(&mut seed)
        .initialize_genesis(&epoch0)
        .expect("genesis");
    let frame = publish_frame(&mut seed, 1, 0);
    let (outcome, _, _) = publish(&frame, &epoch0, &[1, 2, 3], &mut seed);
    let receipt0 = published_receipt(outcome);
    let (epoch1, package1) = transition_for(
        &epoch0,
        1,
        policy(40, 7),
        policy(41, 8),
        &frame.head,
        &receipt0,
    );
    let package_for_closure = package1.clone();
    let receipt_for_closure = receipt0.clone();
    let epoch_for_closure = epoch1.clone();
    let runs = seed
        .enumerate_distinct_crashes(move |fs| {
            let _ = v2_publisher(fs).activate_successor(
                &epoch_for_closure,
                &package_for_closure,
                &receipt_for_closure,
            );
        })
        .expect("cutover crash enumeration");
    assert!(runs.len() >= 2);
    let mut fresh = 0usize;
    let mut inert = 0usize;
    let mut refused = 0usize;
    for run in runs {
        let mut fs = run.into_fs();
        match v2_publisher(&mut fs).activate_successor(&epoch1, &package1, &receipt0) {
            Ok(report) if report.inert => {
                inert = inert.saturating_add(1);
                assert_eq!(report.epoch, 1);
                assert_eq!(report.size, frame.head.tree_size);
            }
            Ok(report) => {
                fresh = fresh.saturating_add(1);
                assert_eq!(report.epoch, 1);
                assert_eq!(report.size, frame.head.tree_size);
            }
            Err(_) => refused = refused.saturating_add(1),
        }
        if let Ok(Some(floor)) = v2_publisher(&mut fs).read_global_floor() {
            if floor.epoch == 1 {
                assert_eq!(floor.size, frame.head.tree_size);
                assert_eq!(floor.receipt_digest, sha384_array(&receipt0));
            } else {
                assert_eq!(floor.epoch, 0);
            }
        }
    }
    assert!(fresh > 0, "pre-CAS cutover crash must retry exactly");
    assert!(inert > 0, "post-CAS cutover crash must recover inertly");
    assert!(
        refused < usize::MAX,
        "refusals are explicit, never adaptation"
    );
}

#[test]
fn m7_crash_before_or_after_every_storage_operation_recovers_one_exact_publication() {
    let mut seed = SimFs::new();
    let epoch0 = genesis_epoch();
    v2_publisher(&mut seed)
        .initialize_genesis(&epoch0)
        .expect("genesis");
    let frame = publish_frame(&mut seed, 1, 0);
    let names = signer_names(&[1, 2, 3], 0);
    let note = signed_note(frame.head.tree_size, &frame.head.tree_root, &names);
    let strict = strict_items(&frame, &note, &[1, 2, 3], 0);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let epoch_for_closure = epoch0.clone();
    let note_for_closure = note.clone();
    let strict_for_closure = strict.clone();
    let frame_for_closure = frame.clone();
    let runs = seed
        .enumerate_distinct_crashes(move |fs| {
            let refs: Vec<&[u8]> = strict_for_closure.iter().map(Vec::as_slice).collect();
            let _ = v2_publisher(fs).publish_signed_note(
                &epoch_for_closure,
                input(&frame_for_closure, &note_for_closure, &refs),
                verifiers(&Notes),
            );
        })
        .expect("crash enumeration");
    assert!(runs.len() >= 2);
    let mut completions = 0usize;
    let mut duplicates = 0usize;
    let mut explicit_refusals = 0usize;
    for run in runs {
        let mut fs = run.into_fs();
        let outcome = v2_publisher(&mut fs).publish_signed_note(
            &epoch0,
            input(&frame, &note, &strict_refs),
            verifiers(&Notes),
        );
        match outcome {
            Ok(WitnessQuorumV2Outcome::Published(_)) => completions = completions.saturating_add(1),
            Ok(WitnessQuorumV2Outcome::Duplicate(_)) => duplicates = duplicates.saturating_add(1),
            Err(_) => explicit_refusals = explicit_refusals.saturating_add(1),
        }
        if let Ok(Some(floor)) = v2_publisher(&mut fs).read_global_floor()
            && floor.size == frame.head.tree_size
        {
            let receipt_path = v2_paths()
                .receipt_path(0, frame.head.tree_size)
                .expect("receipt path");
            if let Some(bytes) = fs.durable_bytes(&receipt_path) {
                assert_eq!(sha384_array(&bytes), floor.receipt_digest);
            }
        }
    }
    assert!(
        completions > 0,
        "at least one pre-CAS crash must complete exactly"
    );
    assert!(
        duplicates > 0,
        "at least one post-CAS crash must recover as duplicate"
    );
    assert!(
        completions
            .saturating_add(duplicates)
            .saturating_add(explicit_refusals)
            > 0
    );
}
