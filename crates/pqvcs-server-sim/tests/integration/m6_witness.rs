//! M6 task 2.2 hosted witness operation and receipt coordination tests.
//!
//! The positive fixture reuses the real M4 publication and witness-quorum
//! publisher; coordinator-specific negatives clone only the typed report after
//! that cryptographic validation has already occurred.

use aws_lc_rs::digest;
use pqvcs_evidence_gate_adapter::portable::{
    parse_witness_contract, PortableOutcomeToken, PortablePolicyPin, PortablePublicationPin,
    PortableRosterPin, PortableScope, PortableWitnessExpectation, PortableWitnessState,
    WITNESS_CONTRACT_SCHEMA,
};
use pqvcs_server_core::checkpoint_v2::{self, CheckpointKind, CheckpointPin};
use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::identity_replay::KeyIdDerivation;
use pqvcs_server_core::note_time::{parse_publication_note, NoteSignatureVerifier};
use pqvcs_server_core::publication_pair::{
    PublicationCadence, PublicationCause, PublicationClockPins, PublicationOutcome,
    PublicationPairInput, PublicationPairPublisher, PublicationPaths, PublicationPins,
};
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::signer_roster::{Operator, Roster};
use pqvcs_server_core::storage::{PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata};
use pqvcs_server_core::strict_heads::StrictWitnessSignatureVerifier;
use pqvcs_server_core::strict_witness::{self, StrictWitnessV1};
use pqvcs_server_core::witness_quorum::{
    WitnessQuorumError, WitnessQuorumInput, WitnessQuorumOutcome, WitnessQuorumPaths,
    WitnessQuorumPins, WitnessQuorumPublisher, WitnessQuorumVerifiers,
};
use pqvcs_server_core::{ProfileSet, StorageFailure, StoragePath};
use pqvcs_server_sim::{SimFs, SimStorageOperation};
use serde_json::json;
use std::collections::BTreeSet;

use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_core::hosted_witness::{
    HostedWitnessCompletion, HostedWitnessCoordinator, HostedWitnessError, HostedWitnessOutcome,
    HostedWitnessPaths, HostedWitnessReconciliation, HostedWitnessRequest, WitnessChainLink,
    WitnessPolicyPin, WitnessPublicationPin, WitnessRosterPin, WitnessWorkBudget,
    MAX_WITNESS_POLL_ATTEMPTS, MAX_WITNESS_SUBMISSION_ATTEMPTS,
};
use pqvcs_server_core::rec_codec::TypedId;
use pqvcs_server_core::time::TimeIntervalMs;
use pqvcs_server_core::witness_intake_reconciliation::{
    MonitorCheckQuorum, PairClockObservation, ProtectedWriteDecision, ProtectedWriteRefusal,
    ReconciliationMutationOutcome, ReconciliationPaths, WitnessGossip, WitnessGossipOutcome,
    WitnessIntakeReconciliation, WitnessIntakeReconciliationPin, WitnessedPairHead,
};
use pqvcs_server_core::witness_quorum::WitnessQuorumReport;

use crate::common::{b, RingNativeHasher as Hasher};
const DOMAIN: [u8; 16] = [0xd0; 16];
const IDENTITY_LOG: [u8; 16] = [0x11; 16];
const JOURNAL_LOG: [u8; 16] = [0x33; 16];
const PUBLICATION_LOG: [u8; 16] = [0x77; 16];
const ORIGIN: &[u8] = b"authority.example/private-c2sp";
const STRICT: &[u8] = b"pqvcs-profile-strict-v1";
const ALG_STRICT: &[u8] = b"ML-DSA-87";
const PUBLISHER: &[u8] = b"pub+zzzz";
const OP1_A: &[u8] = b"n1+aaaa";
const OP1_B: &[u8] = b"n1+bbbb";
const OP2: &[u8] = b"n2+cccc";
const OP3: &[u8] = b"n3+dddd";
const OP4: &[u8] = b"n4+eeee";

fn u64be(x: u64) -> Vec<u8> {
    x.to_be_bytes().to_vec()
}
fn d(x: [u8; 16]) -> Vec<u8> {
    b(&x)
}
fn k(fill: u8) -> Vec<u8> {
    b(&[fill; 48])
}
fn id(fill: u8) -> Vec<u8> {
    [b(b"sha384"), b(&[fill; 48])].concat()
}
fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}
fn sha384_array(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}
fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}

fn hex_string(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn base64_encode(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let value = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(value >> 18) as usize & 63]);
        out.push(ALPHABET[(value >> 12) as usize & 63]);
        out.push(if chunk.len() > 1 {
            ALPHABET[(value >> 6) as usize & 63]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[value as usize & 63]
        } else {
            b'='
        });
    }
    out
}

fn sh() -> Vec<u8> {
    let mut out = b(STRICT);
    out.extend(b(ALG_STRICT));
    out.extend((1u32).to_be_bytes());
    out.extend(b(&[7; 48]));
    out
}

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

#[derive(Debug)]
struct TestKeys;
impl KeyIdDerivation for TestKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        (algorithm == ALG_STRICT).then(|| sha384_array(&[b(algorithm), b(public)].concat()))
    }
}

#[derive(Debug)]
struct Notes(Vec<Vec<u8>>);

fn note_signature(key: &[u8], note_text: &[u8]) -> Vec<u8> {
    let mut material = b"m6-test-note-signature/v1\0".to_vec();
    material.extend(b(key));
    material.extend(b(note_text));
    sha256(&material)
}

impl NoteSignatureVerifier for Notes {
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        let separator = signed_note
            .windows(2)
            .rposition(|window| window == b"\n\n")?;
        let signature_bytes = signed_note.get(separator.saturating_add(2)..)?;
        let text = std::str::from_utf8(signature_bytes).ok()?;
        let mut valid_signers = BTreeSet::new();
        for line in text.lines() {
            let Some(rest) = line.strip_prefix("— ") else {
                continue;
            };
            let (name, signature) = rest.split_once(' ')?;
            let Some(key) = self.0.iter().find(|key| signer_name(key) == Some(name)) else {
                continue;
            };
            let expected = base64_encode(&note_signature(key, note_text));
            if signature.as_bytes() != expected.as_slice() {
                return None;
            }
            valid_signers.insert(name);
        }
        Some(
            self.0
                .iter()
                .filter(|key| signer_name(key).is_some_and(|name| valid_signers.contains(name)))
                .cloned()
                .collect(),
        )
    }
}

fn signer_name(key: &[u8]) -> Option<&'static str> {
    if key == PUBLISHER {
        Some("pub")
    } else if key == OP1_A {
        Some("op1a")
    } else if key == OP1_B {
        Some("op1b")
    } else if key == OP2 {
        Some("op2")
    } else if key == OP3 {
        Some("op3")
    } else if key == OP4 {
        Some("op4")
    } else {
        None
    }
}

fn signer_key(name: &str) -> Vec<u8> {
    match name {
        "pub" => PUBLISHER.to_vec(),
        "op1a" => OP1_A.to_vec(),
        "op1b" => OP1_B.to_vec(),
        "op2" => OP2.to_vec(),
        "op3" => OP3.to_vec(),
        "op4" => OP4.to_vec(),
        other => [b"attacker+".as_slice(), other.as_bytes()].concat(),
    }
}

fn strict_test_operator(statement: &StrictWitnessV1) -> Option<u8> {
    let key_id = statement.header.key_ids.first()?;
    let operator = (1..=4).find(|operator| operator_key(*operator) == *key_id)?;
    if statement.operator != [operator; 16] {
        return None;
    }
    Some(operator)
}

fn strict_statement_preimage(statement: &StrictWitnessV1) -> Vec<u8> {
    let mut out = b"m6-test-strict-statement/v1\0".to_vec();
    out.extend(b(pqvcs_server_core::wire::profile_id(
        statement.header.profile,
    )));
    out.extend(b(&statement.header.algorithm));
    out.extend((statement.header.key_ids.len() as u32).to_be_bytes());
    for key_id in &statement.header.key_ids {
        out.extend(b(key_id));
    }
    out.extend(d(statement.operator));
    out.extend(u64be(statement.roster_epoch));
    out.extend(d(statement.domain));
    out.extend(d(statement.log));
    out.extend(u64be(statement.kind));
    out.extend(u64be(statement.size));
    out.extend(typed_id_parts(&statement.native_root));
    out.extend(u64be(statement.cut_size));
    out.extend(typed_id_parts(&statement.cut_root));
    out.extend(typed_id_parts(&statement.native_head_payload));
    out.extend(b(&statement.origin));
    out.extend(u64be(statement.publication_position));
    out.extend(b(&statement.note_body_digest));
    out
}

fn strict_signature(operator: u8, statement: &StrictWitnessV1, payload: &[u8]) -> Vec<u8> {
    let mut material = b"m6-test-strict-signature/v1\0".to_vec();
    material.extend(b(&strict_public(operator)));
    material.extend(b(&strict_statement_preimage(statement)));
    material.extend(b(payload));
    sha256(&material)
}

#[derive(Debug)]
struct StrictSignatures;
impl StrictWitnessSignatureVerifier for StrictSignatures {
    fn verify_strict_witness_signature(
        &self,
        statement: &StrictWitnessV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        if algorithm != ALG_STRICT {
            return None;
        }
        let Some(operator) = strict_test_operator(statement) else {
            return Some(false);
        };
        let expected_key = operator_key(operator);
        let key_matches = statement.header.key_ids.len() == 1
            && statement.header.key_ids.first() == Some(&expected_key);
        let expected = strict_signature(operator, statement, payload);
        Some(
            key_matches
                && statement.header.algorithm.as_slice() == algorithm
                && signature == expected.as_slice(),
        )
    }
}

fn strict_public(fill: u8) -> Vec<u8> {
    vec![fill; 2_592]
}
fn strict_pk(fill: u8) -> Vec<u8> {
    [b(ALG_STRICT), b(&strict_public(fill))].concat()
}
fn operator_key(operator: u8) -> [u8; 48] {
    sha384_array(&[b(ALG_STRICT), b(&strict_public(operator))].concat())
}
fn operator(id: u8, note_keys: &[&[u8]]) -> Operator {
    Operator {
        id: [id; 16],
        note_keys: note_keys.iter().map(|key| key.to_vec()).collect(),
        strict_pk: Some(strict_pk(id)),
        monitor_pk: strict_pk(id.saturating_add(20)),
    }
}
fn roster() -> Roster {
    Roster {
        log: PUBLICATION_LOG,
        origin: ORIGIN.to_vec(),
        epoch: 0,
        f: 1,
        q: 3,
        operators: vec![
            operator(1, &[OP1_A, OP1_B]),
            operator(2, &[OP2]),
            operator(3, &[OP3]),
            operator(4, &[OP4]),
        ],
    }
}

fn publication_pins() -> PublicationPins {
    PublicationPins {
        identity: CheckpointPin {
            domain: DOMAIN,
            log: IDENTITY_LOG,
            kind: CheckpointKind::Identity,
        },
        dependent: CheckpointPin {
            domain: DOMAIN,
            log: JOURNAL_LOG,
            kind: CheckpointKind::AuthorityJournal,
        },
        origin: ORIGIN.to_vec(),
        native: NativeHash::Sha384,
        profiles: ProfileSet::all(),
    }
}
fn quorum_paths() -> WitnessQuorumPaths {
    WitnessQuorumPaths::new(
        path("pub/quorum-state.bin"),
        path("pub/notes"),
        path("pub/strict"),
    )
    .expect("distinct quorum paths")
}
fn quorum_pins() -> WitnessQuorumPins {
    WitnessQuorumPins {
        publication: publication_pins(),
        roster: roster(),
        publisher_note_key: PUBLISHER.to_vec(),
    }
}
fn quorum_publisher(fs: &mut SimFs) -> WitnessQuorumPublisher<&mut SimFs> {
    WitnessQuorumPublisher::new(fs, quorum_paths(), quorum_pins()).expect("valid quorum publisher")
}

#[allow(clippy::too_many_arguments)]
fn checkpoint(
    log: [u8; 16],
    kind: u64,
    size: u64,
    root: u8,
    serial: u64,
    position: u64,
    anchor_index: u64,
    anchor_hash: &[u8],
    time_ms: u64,
) -> Vec<u8> {
    [
        b"pqvcs/checkpoint/v2\0".to_vec(),
        sh(),
        d(DOMAIN),
        d(log),
        u64be(kind),
        b(STRICT),
        b(b"sha384"),
        k(0x20),
        u64be(0),
        u64be(size),
        id(root),
        u64be(40),
        id(0x31),
        u64be(7),
        id(0x32),
        u64be(serial),
        u64be(position),
        b(ORIGIN),
        u64be(anchor_index),
        b(anchor_hash),
        u64be(time_ms),
        u64be(time_ms.saturating_sub(10)),
    ]
    .concat()
}
fn pair() -> (Vec<u8>, Vec<u8>) {
    let anchor = checkpoint(IDENTITY_LOG, 2, 7, 0x32, 1, 0, 0, b"", 1_000);
    let anchor_hash = sha384(&anchor);
    let dependent = checkpoint(JOURNAL_LOG, 3, 40, 0x31, 1, 1, 0, &anchor_hash, 1_000);
    (anchor, dependent)
}
fn cut() -> pqvcs_server_core::PublicationCut {
    pqvcs_server_core::PublicationCut {
        cut_size: 40,
        cut_root: pqvcs_server_core::rec_codec::TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x31; 48],
        },
        identity_size: 7,
        identity_root: pqvcs_server_core::rec_codec::TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x32; 48],
        },
    }
}

struct Fixture {
    fs: SimFs,
    head: pqvcs_server_core::PublicationHead,
    anchor: Vec<u8>,
    dependent: Vec<u8>,
}
fn fixture() -> Fixture {
    let mut fs = SimFs::new();
    let (anchor, dependent) = pair();
    let cut = cut();
    let outcome = {
        let mut publisher = PublicationPairPublisher::new(
            &mut fs,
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
        .expect("publisher");
        publisher
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                PublicationPairInput {
                    anchor_payload: &anchor,
                    dependent_payload: &dependent,
                    cut: &cut,
                },
                &Hasher,
            )
            .expect("pair")
    };
    let PublicationOutcome::Published(report) = outcome else {
        panic!("pair must publish")
    };
    Fixture {
        fs,
        head: report.head,
        anchor,
        dependent,
    }
}

const FIRST_NOTE_SIGNERS: &[&str] = &["pub", "op1a", "op1b", "op2", "op3"];
const SECOND_NOTE_SIGNERS: &[&str] = &["pub", "op2", "op3", "op4"];
const TWO_OPERATOR_NOTE_SIGNERS: &[&str] = &["pub", "op1a", "op1b", "op2"];

fn signed_note_with_signers(size: u64, root: &[u8], signers: &[&str]) -> Vec<u8> {
    let mut note_text = ORIGIN.to_vec();
    note_text.extend_from_slice(b"\n");
    note_text.extend_from_slice(size.to_string().as_bytes());
    note_text.extend_from_slice(b"\n");
    note_text.extend_from_slice(&base64_encode(root));
    note_text.extend_from_slice(b"\n");
    let mut out = note_text.clone();
    out.extend_from_slice(b"\n");
    for signer in signers {
        let key = signer_key(signer);
        let signature = base64_encode(&note_signature(&key, &note_text));
        out.extend_from_slice("— ".as_bytes());
        out.extend_from_slice(signer.as_bytes());
        out.extend_from_slice(b" ");
        out.extend_from_slice(&signature);
        out.extend_from_slice(b"\n");
    }
    out
}

fn signed_note(size: u64, root: &[u8]) -> Vec<u8> {
    signed_note_with_signers(size, root, FIRST_NOTE_SIGNERS)
}

fn note_keys() -> Notes {
    Notes(vec![
        PUBLISHER.to_vec(),
        OP1_A.to_vec(),
        OP1_B.to_vec(),
        OP2.to_vec(),
        OP3.to_vec(),
        OP4.to_vec(),
    ])
}
fn verifiers<'a>(notes: &'a Notes) -> WitnessQuorumVerifiers<'a> {
    WitnessQuorumVerifiers {
        notes,
        strict_signatures: &StrictSignatures,
        native: &Hasher,
        keys: &TestKeys,
    }
}

fn sh_strict_key(key: [u8; 48]) -> Vec<u8> {
    [
        b(STRICT),
        b(ALG_STRICT),
        (1u32).to_be_bytes().to_vec(),
        b(&key),
    ]
    .concat()
}
fn typed_id_parts(id: &(Vec<u8>, Vec<u8>)) -> Vec<u8> {
    [b(&id.0), b(&id.1)].concat()
}
fn witness_payload(
    checkpoint: &pqvcs_server_core::checkpoint_v2::CheckpointV2,
    payload_id: &[u8],
    operator: u8,
    note_digest: &[u8],
) -> Vec<u8> {
    let mut out = strict_witness::TAG.to_vec();
    out.extend(sh_strict_key(operator_key(operator)));
    out.extend(b(&[operator; 16]));
    out.extend(u64be(0));
    out.extend(b(&checkpoint.domain));
    out.extend(b(&checkpoint.log));
    out.extend(u64be(checkpoint_kind_code(checkpoint.kind)));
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
fn checkpoint_kind_code(kind: CheckpointKind) -> u64 {
    match kind {
        CheckpointKind::Repo => 1,
        CheckpointKind::Identity => 2,
        CheckpointKind::AuthorityJournal => 3,
        CheckpointKind::Artifact => 4,
    }
}

fn decode_test_strict_statement(
    statement: &[u8],
    pin: &CheckpointPin,
    operator: u8,
) -> StrictWitnessV1 {
    let operators = [([operator; 16], operator_key(operator))];
    strict_witness::decode(
        statement,
        &ProfileSet::all(),
        &strict_witness::WitnessPin {
            domain: pin.domain,
            log: pin.log,
            kind: checkpoint_kind_code(pin.kind),
            native_hash: b"sha384",
            roster_epoch: 0,
            operators: &operators,
        },
    )
    .expect("test strict statement decodes")
}

fn strict_item(statement: &[u8], signature: &[u8]) -> Vec<u8> {
    [b(statement), b(ALG_STRICT), b(signature)].concat()
}

fn strict_statement_and_signature(
    checkpoint_payload: &[u8],
    pin: &CheckpointPin,
    note_digest: &[u8],
    operator: u8,
) -> (Vec<u8>, Vec<u8>) {
    let pins = publication_pins();
    let checkpoint =
        checkpoint_v2::decode(checkpoint_payload, &pins.profiles, pin).expect("checkpoint");
    let payload_id = sha384(checkpoint_payload);
    let statement = witness_payload(&checkpoint, &payload_id, operator, note_digest);
    let decoded = decode_test_strict_statement(&statement, pin, operator);
    let signature = strict_signature(operator, &decoded, &statement);
    (statement, signature)
}

fn strict_items_for_payloads(
    anchor: &[u8],
    dependent: &[u8],
    note: &[u8],
    operators: &[u8],
) -> Vec<Vec<u8>> {
    let parsed = parse_publication_note(note, 0).expect("note parses");
    let note_digest = sha384(&parsed.note_text);
    let pins = publication_pins();
    let mut out = Vec::new();
    for (payload, pin) in [(anchor, &pins.identity), (dependent, &pins.dependent)] {
        for operator in operators {
            let (statement, signature) =
                strict_statement_and_signature(payload, pin, &note_digest, *operator);
            out.push(strict_item(&statement, &signature));
        }
    }
    out
}

fn strict_items(fixture: &Fixture, note: &[u8]) -> Vec<Vec<u8>> {
    strict_items_for_payloads(&fixture.anchor, &fixture.dependent, note, &[1, 2, 3])
}

fn input<'a>(
    head: &'a pqvcs_server_core::PublicationHead,
    anchor: &'a [u8],
    dependent: &'a [u8],
    note: &'a [u8],
    strict: &'a [&'a [u8]],
) -> WitnessQuorumInput<'a> {
    WitnessQuorumInput {
        head,
        anchor_payload: anchor,
        dependent_payload: dependent,
        signed_note: note,
        strict_items: strict,
    }
}

fn hosted_scope() -> HostedScope {
    let identity =
        HostedRepositoryIdentity::new([0xa1; 16], 1, b"sha384".to_vec(), STRICT.to_vec())
            .expect("identity");
    HostedScope::new(
        [0xa0; 16],
        identity,
        JOURNAL_LOG,
        PUBLICATION_LOG,
        b"refs/heads/main".to_vec(),
    )
    .expect("scope")
}

fn policy_pin() -> WitnessPolicyPin {
    WitnessPolicyPin {
        policy_id: [0xb0; 48],
        digest: [0xb1; 48],
        epoch: 1,
        version: 1,
    }
}

fn roster_pin() -> WitnessRosterPin {
    let roster = roster();
    let encoded = roster.encode().expect("roster encodes");
    WitnessRosterPin {
        digest: sha384_array(&encoded),
        epoch: roster.epoch,
        q: roster.q,
        f: roster.f,
        operators: roster
            .operators
            .iter()
            .map(|operator| operator.id)
            .collect(),
    }
}

fn hosted_paths() -> HostedWitnessPaths {
    HostedWitnessPaths::new(
        path("host/witness-state.bin"),
        path("host/requests"),
        path("host/receipts"),
    )
    .expect("hosted witness paths")
}

fn coordinator(fs: &mut SimFs) -> HostedWitnessCoordinator<'_, &mut SimFs> {
    let notes = Box::leak(Box::new(note_keys()));
    let verifiers = WitnessQuorumVerifiers {
        notes,
        strict_signatures: Box::leak(Box::new(StrictSignatures)),
        native: Box::leak(Box::new(Hasher)),
        keys: Box::leak(Box::new(TestKeys)),
    };
    HostedWitnessCoordinator::new_verified(
        fs,
        hosted_paths(),
        hosted_scope(),
        policy_pin(),
        roster_pin(),
        quorum_pins(),
        verifiers,
    )
    .expect("verified coordinator")
}

fn publication_pin(report: &WitnessQuorumReport) -> WitnessPublicationPin {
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

fn witness_request(id: &[u8], report: &WitnessQuorumReport) -> HostedWitnessRequest {
    HostedWitnessRequest {
        request_id: id.to_vec(),
        policy: policy_pin(),
        roster: roster_pin(),
        publication: publication_pin(report),
    }
}

fn publish_report(fixture: &mut Fixture) -> WitnessQuorumReport {
    let note = signed_note(fixture.head.tree_size, &fixture.head.tree_root);
    let strict = strict_items(fixture, &note);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let outcome = {
        let notes = note_keys();
        let mut publisher = quorum_publisher(&mut fixture.fs);
        publisher
            .publish_signed_note(
                input(
                    &fixture.head,
                    &fixture.anchor,
                    &fixture.dependent,
                    &note,
                    &strict_refs,
                ),
                verifiers(&notes),
            )
            .expect("positive witness quorum")
    };
    let WitnessQuorumOutcome::Published(report) = outcome else {
        panic!("first quorum publication must be fresh")
    };
    *report
}

fn second_pair() -> (Vec<u8>, Vec<u8>) {
    let anchor = checkpoint(IDENTITY_LOG, 2, 7, 0x32, 2, 2, 0, b"", 2_000);
    let anchor_hash = sha384(&anchor);
    let dependent = checkpoint(JOURNAL_LOG, 3, 40, 0x31, 2, 3, 2, &anchor_hash, 2_000);
    (anchor, dependent)
}

fn publish_second_report(fixture: &mut Fixture) -> WitnessQuorumReport {
    let (anchor, dependent) = second_pair();
    let outcome = {
        let mut publisher = PublicationPairPublisher::new(
            &mut fixture.fs,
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
        .expect("publisher");
        publisher
            .publish_pair(
                2_000,
                PublicationCause::DependentActivity,
                PublicationPairInput {
                    anchor_payload: &anchor,
                    dependent_payload: &dependent,
                    cut: &cut(),
                },
                &Hasher,
            )
            .expect("second pair")
    };
    let PublicationOutcome::Published(pair_report) = outcome else {
        panic!("second pair must publish")
    };
    let note = signed_note_with_signers(
        pair_report.head.tree_size,
        &pair_report.head.tree_root,
        SECOND_NOTE_SIGNERS,
    );
    let strict = strict_items_for_payloads(&anchor, &dependent, &note, &[2, 3, 4]);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let outcome = {
        let notes = note_keys();
        let mut publisher = quorum_publisher(&mut fixture.fs);
        publisher
            .publish_signed_note(
                input(&pair_report.head, &anchor, &dependent, &note, &strict_refs),
                verifiers(&notes),
            )
            .expect("successor witness quorum")
    };
    let WitnessQuorumOutcome::Published(report) = outcome else {
        panic!("successor quorum publication must be fresh")
    };
    assert_eq!(
        report.operators,
        [[2; 16], [3; 16], [4; 16]].into_iter().collect()
    );
    *report
}

fn open_and_complete(
    fixture: &mut Fixture,
) -> (
    HostedWitnessRequest,
    WitnessQuorumReport,
    pqvcs_server_core::hosted_witness::HostedWitnessReceipt,
) {
    let report = publish_report(fixture);
    let request = witness_request(b"wit-req-1", &report);
    let accepted = {
        let mut service = coordinator(&mut fixture.fs);
        service.open_request(&request).expect("open")
    };
    assert!(matches!(
        accepted,
        HostedWitnessOutcome::AcceptedPending { .. }
    ));
    let outcome = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &report,
                chain_links: &[],
            })
            .expect("complete")
    };
    let HostedWitnessOutcome::AcceptedReceipt(receipt) = outcome else {
        panic!("valid completion must issue receipt")
    };
    (request, report, *receipt)
}

pub(crate) fn positive_receipt_for_journey() -> (
    HostedWitnessRequest,
    WitnessQuorumReport,
    pqvcs_server_core::hosted_witness::HostedWitnessReceipt,
    Vec<u8>,
) {
    let mut fixture = fixture();
    let (request, report, receipt) = open_and_complete(&mut fixture);
    let receipt_bytes = receipt.encode_vec().expect("journey receipt bytes");
    let request_digest = request.digest().expect("journey request digest");
    let receipt_path = hosted_paths()
        .receipt_path(request_digest)
        .expect("journey receipt path");
    assert_eq!(
        fixture.fs.durable_bytes(&receipt_path),
        Some(receipt_bytes.clone()),
        "journey receipt must be durable before the hosted reply"
    );
    (request, report, receipt, receipt_bytes)
}

#[test]
fn m6_witness_positive_receipt_is_durable_before_reply_and_exact_retry_is_inert() {
    let mut fixture = fixture();
    let (request, report, receipt) = open_and_complete(&mut fixture);
    assert_eq!(receipt.operators.len(), 3);
    assert_eq!(receipt.signed_note, report.response.signed_note);
    assert_eq!(receipt.strict_items, report.response.strict_items);
    let receipt_bytes = receipt.encode_vec().expect("receipt bytes");
    let request_digest = request.digest().expect("request digest");
    let receipt_path = hosted_paths()
        .receipt_path(request_digest)
        .expect("receipt path");
    assert_eq!(
        fixture.fs.durable_bytes(&receipt_path),
        Some(receipt_bytes.clone())
    );
    assert!(fixture.fs.durable_bytes(hosted_paths().state()).is_some());
    assert!(fixture.fs.dir_was_synced(&path("host/receipts")));
    assert!(fixture.fs.dir_was_synced(&path("host")));
    replay_receipt_offline(&fixture, &receipt);
    let state_before = fixture.fs.volatile_metadata(hosted_paths().state());
    let retry = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &report,
                chain_links: &[],
            })
            .expect("exact retry")
    };
    let HostedWitnessOutcome::InertRetry(recovered) = retry else {
        panic!("exact completed retry must be inert")
    };
    assert_eq!(recovered.encode_vec().expect("bytes"), receipt_bytes);
    assert_eq!(
        fixture.fs.volatile_metadata(hosted_paths().state()),
        state_before
    );
}

#[test]
fn m6_witness_unsigned_completion_cannot_reuse_completed_exact_retry() {
    let mut fixture = fixture();
    let (request, report, _receipt) = open_and_complete(&mut fixture);
    let mut unsigned = report.clone();
    unsigned.response.signed_note = signed_note_with_signers(
        fixture.head.tree_size,
        &fixture.head.tree_root,
        &["attacker"],
    );
    let state_before = fixture.fs.volatile_metadata(hosted_paths().state());

    let error = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &unsigned,
                chain_links: &[],
            })
            .expect_err("unsigned retry evidence must not ride the completed request")
    };
    assert_eq!(
        error,
        HostedWitnessError::ReportMismatch("cryptographicEvidence")
    );
    assert_eq!(
        fixture.fs.volatile_metadata(hosted_paths().state()),
        state_before
    );
}

#[test]
fn m6_witness_reconciliation_replays_history_while_live_write_checks_stay_fail_closed() {
    let mut fixture = fixture();
    let (_request, report, receipt) = open_and_complete(&mut fixture);
    replay_receipt_offline(&fixture, &receipt);

    let pin = reconciliation_pin();
    let witnessed = witnessed_pair_head(&fixture, &report.response.signed_note);
    {
        let mut client = WitnessIntakeReconciliation::bootstrap(
            &mut fixture.fs,
            reconciliation_paths(),
            pin.clone(),
        )
        .expect("reconciliation bootstrap");
        for (operator_index, expected_quorum) in [(0usize, false), (1, false), (2, true)] {
            let gossip = witness_gossip(&pin, &witnessed, operator_index);
            let gossip_report = client
                .observe_witness_gossip(&gossip)
                .expect("independent operator evidence");
            assert_eq!(gossip_report.outcome, WitnessGossipOutcome::Stored);
            assert_eq!(gossip_report.quorum_met, expected_quorum);
        }

        let historical = client.verify_historical(&witnessed.head);
        assert!(historical.verified);
        assert_eq!(historical.operator_count, 3);
        let cold = client.evaluate_protected_write(
            TimeIntervalMs::new(1_010, 1_020).expect("current write interval"),
        );
        assert!(matches!(cold.decision, ProtectedWriteDecision::Refused));
        assert!(cold
            .refusals
            .contains(&ProtectedWriteRefusal::PairClockUnknown));
        assert!(cold
            .refusals
            .contains(&ProtectedWriteRefusal::CheckClockUnknown));

        assert_eq!(
            client
                .observe_pair_clock(&pair_observation(&pin, &witnessed))
                .expect("complete-pair clock"),
            ReconciliationMutationOutcome::Recorded
        );
        assert_eq!(
            client
                .observe_check_quorum(&stale_check_quorum(&pin, &witnessed))
                .expect("stale check quorum"),
            ReconciliationMutationOutcome::Recorded
        );
        let stale = client.evaluate_protected_write(
            TimeIntervalMs::new(1_010, 1_020).expect("current write interval"),
        );
        assert!(matches!(stale.decision, ProtectedWriteDecision::Refused));
        assert!(stale
            .refusals
            .contains(&ProtectedWriteRefusal::CheckClockStale));
        assert!(!stale
            .refusals
            .contains(&ProtectedWriteRefusal::WitnessCheckMismatch));
        assert!(!stale
            .refusals
            .contains(&ProtectedWriteRefusal::NoWitnessQuorum));
        assert!(client.verify_historical(&witnessed.head).verified);
    }

    let reopened = WitnessIntakeReconciliation::open(&mut fixture.fs, reconciliation_paths(), pin)
        .expect("reconciliation reopen");
    let replayed = reopened.verify_historical(&witnessed.head);
    assert!(replayed.verified);
    assert_eq!(replayed.operator_count, 3);
    assert!(fixture
        .fs
        .durable_bytes(&path("host/reconciliation-state.bin"))
        .is_some());
}

#[test]
fn m6_witness_duplicate_operator_coverage_and_conflicting_retries_do_not_mutate() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let insufficient_note = signed_note_with_signers(
        fixture.head.tree_size,
        &fixture.head.tree_root,
        TWO_OPERATOR_NOTE_SIGNERS,
    );
    let mut insufficient = report.clone();
    insufficient.operators = [[1; 16], [2; 16]].into_iter().collect();
    for head in &mut insufficient.strict_heads {
        head.operators = insufficient.operators.clone();
    }
    insufficient.response.signed_note = insufficient_note.clone();
    insufficient.response.strict_items = strict_items_for_payloads(
        &fixture.anchor,
        &fixture.dependent,
        &insufficient_note,
        &[1, 2],
    );
    let request = witness_request(b"dup-operators", &report);
    {
        let mut service = coordinator(&mut fixture.fs);
        service.open_request(&request).expect("open");
        let error = service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &insufficient,
                chain_links: &[],
            })
            .expect_err("two distinct operators cannot meet q=3");
        assert_eq!(
            error,
            HostedWitnessError::QuorumInsufficient {
                required: 3,
                seen: 2
            }
        );
    }
    let request_digest = request.digest().expect("digest");
    let receipt_path = hosted_paths().receipt_path(request_digest).expect("path");
    assert!(fixture.fs.volatile_bytes(&receipt_path).is_none());

    let pin = reconciliation_pin();
    let witnessed = witnessed_pair_head(&fixture, &report.response.signed_note);
    {
        let mut client = WitnessIntakeReconciliation::bootstrap(
            &mut fixture.fs,
            reconciliation_paths(),
            pin.clone(),
        )
        .expect("reconciliation bootstrap");
        for operator_index in 0..2 {
            let report = client
                .observe_witness_gossip(&witness_gossip(&pin, &witnessed, operator_index))
                .expect("partial operator evidence");
            assert!(!report.quorum_met);
        }
        let blocked = client.evaluate_protected_write(
            TimeIntervalMs::new(1_010, 1_020).expect("current write interval"),
        );
        assert!(matches!(blocked.decision, ProtectedWriteDecision::Refused));
        assert!(blocked
            .refusals
            .contains(&ProtectedWriteRefusal::NoWitnessQuorum));
    }

    let mut altered = request.clone();
    altered.publication.tree_root.reverse();
    let conflict = {
        let mut service = coordinator(&mut fixture.fs);
        service.open_request(&altered).expect("conflicting retry")
    };
    assert_eq!(conflict, HostedWitnessOutcome::Conflict("requestId"));

    let mut second_id = request.clone();
    second_id.request_id = b"other-request".to_vec();
    let subject_conflict = {
        let mut service = coordinator(&mut fixture.fs);
        service.open_request(&second_id).expect("subject conflict")
    };
    assert_eq!(
        subject_conflict,
        HostedWitnessOutcome::Conflict("publicationSubject")
    );
}

#[test]
fn m6_witness_caller_asserted_report_operators_do_not_replace_verification() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let request = witness_request(b"claimed-operators", &report);
    let mut claimed = report.clone();
    claimed.operators.pop_first();

    let error = {
        let mut service = coordinator(&mut fixture.fs);
        service.open_request(&request).expect("open");
        service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &claimed,
                chain_links: &[],
            })
            .expect_err("caller assertion cannot erase verified operator coverage")
    };
    assert_eq!(
        error,
        HostedWitnessError::ReportMismatch("cryptographicEvidence")
    );
    let request_digest = request.digest().expect("digest");
    assert!(fixture
        .fs
        .volatile_bytes(&hosted_paths().receipt_path(request_digest).expect("path"))
        .is_none());
}

#[test]
fn m6_witness_forged_report_signature_is_rejected_without_receipt() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let request = witness_request(b"forged-report", &report);
    let mut forged = report.clone();
    let signature = forged
        .response
        .strict_items
        .first_mut()
        .and_then(|item| item.last_mut())
        .expect("strict signature bytes");
    *signature ^= 1;

    let error = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .open_request(&request)
            .expect("open forged report request");
        service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &forged,
                chain_links: &[],
            })
            .expect_err("forged strict signature must fail closed")
    };
    assert_eq!(error, HostedWitnessError::StrictHeadMissing);
    let request_digest = request.digest().expect("request digest");
    assert!(fixture
        .fs
        .volatile_bytes(
            &hosted_paths()
                .receipt_path(request_digest)
                .expect("receipt path")
        )
        .is_none());
    assert!(matches!(
        {
            let mut service = coordinator(&mut fixture.fs);
            service.reconcile(&request.request_id).expect("reconcile")
        },
        HostedWitnessReconciliation::Pending {
            receipt_present: false
        }
    ));
}

#[test]
fn m6_witness_forged_or_unsigned_note_signatures_are_rejected_without_receipt() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);

    let mut forged = report.clone();
    let mut forged_note = forged.response.signed_note.clone();
    let publisher_line = "— pub ".as_bytes();
    let signature_at = forged_note
        .windows(publisher_line.len())
        .position(|window| window == publisher_line)
        .expect("publisher signature line")
        .saturating_add(publisher_line.len());
    let first_signature_byte = forged_note
        .get_mut(signature_at)
        .expect("publisher signature byte");
    *first_signature_byte = if *first_signature_byte == b'A' {
        b'B'
    } else {
        b'A'
    };
    forged.response.signed_note = forged_note;

    let mut unsigned = report.clone();
    unsigned.response.signed_note = signed_note_with_signers(
        fixture.head.tree_size,
        &fixture.head.tree_root,
        &["attacker"],
    );

    let cases: Vec<(&[u8], WitnessQuorumReport)> = vec![
        (&b"forged-note"[..], forged),
        (&b"unsigned-note"[..], unsigned),
    ];
    for (request_id, candidate) in cases {
        let request = witness_request(request_id, &report);
        let error = {
            let mut service = coordinator(&mut fixture.fs);
            service.open_request(&request).expect("open note negative");
            service
                .complete_request(&HostedWitnessCompletion {
                    request: &request,
                    report: &candidate,
                    chain_links: &[],
                })
                .expect_err("unverified note signature must fail closed")
        };
        assert_eq!(
            error,
            HostedWitnessError::ReportMismatch("cryptographicEvidence")
        );
        let request_digest = request.digest().expect("request digest");
        assert!(fixture
            .fs
            .volatile_bytes(
                &hosted_paths()
                    .receipt_path(request_digest)
                    .expect("receipt path")
            )
            .is_none());
    }
}

#[test]
fn m6_witness_attacker_publication_origin_fails_closed() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let mut request = witness_request(b"attacker-origin", &report);
    request.publication.origin = b"attacker.example/other-origin".to_vec();

    let error = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .open_request(&request)
            .expect("open attacker origin");
        service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &report,
                chain_links: &[],
            })
            .expect_err("attacker-controlled publication origin must fail closed")
    };
    assert_eq!(error, HostedWitnessError::ReportMismatch("origin"));
    let request_digest = request.digest().expect("request digest");
    assert!(fixture
        .fs
        .volatile_bytes(
            &hosted_paths()
                .receipt_path(request_digest)
                .expect("receipt path")
        )
        .is_none());
}

#[test]
fn m6_witness_stripped_dependent_strict_coverage_fails_closed() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let dependent_head = typed_sha384(&sha384(&fixture.dependent));
    let mut request = witness_request(b"stripped-dependent", &report);
    request
        .publication
        .strict_heads
        .retain(|head| head != &dependent_head);
    assert_eq!(request.publication.strict_heads.len(), 1);
    let mut stripped = report.clone();
    stripped
        .strict_heads
        .retain(|head| head.payload != dependent_head);
    assert_eq!(stripped.strict_heads.len(), 1);
    assert_eq!(stripped.response.strict_items.len(), 6);
    stripped.response.strict_items.truncate(3);

    let error = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .open_request(&request)
            .expect("open underdeclared strict coverage");
        service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &stripped,
                chain_links: &[],
            })
            .expect_err("dependent strict-head coverage cannot be stripped")
    };
    assert_eq!(error, HostedWitnessError::StrictHeadMissing);
    let request_digest = request.digest().expect("request digest");
    assert!(fixture
        .fs
        .volatile_bytes(
            &hosted_paths()
                .receipt_path(request_digest)
                .expect("receipt path")
        )
        .is_none());
}

#[test]
fn m6_witness_tampered_note_text_fails_signature_verification() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let original_note = report.response.signed_note.clone();
    let separator = original_note
        .windows(2)
        .position(|window| window == b"\n\n")
        .expect("note signature separator");
    let insert_at = separator.saturating_add(1);
    let (before, after) = original_note.split_at(insert_at);
    let mut tampered_note = Vec::with_capacity(
        original_note
            .len()
            .saturating_add("extension:tampered\n".len()),
    );
    tampered_note.extend_from_slice(before);
    tampered_note.extend_from_slice(b"extension:tampered\n");
    tampered_note.extend_from_slice(after);

    let parsed = parse_publication_note(&tampered_note, 0).expect("tampered note still parses");
    let notes = note_keys();
    assert!(notes
        .verify_note_signers(&parsed.note_text, &tampered_note)
        .is_none());

    let mut tampered = report.clone();
    tampered.response.signed_note = tampered_note;
    let request = witness_request(b"tampered-note-text", &report);
    let error = {
        let mut service = coordinator(&mut fixture.fs);
        service.open_request(&request).expect("open tampered note");
        service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &tampered,
                chain_links: &[],
            })
            .expect_err("tampered note text must fail signature verification")
    };
    assert_eq!(
        error,
        HostedWitnessError::ReportMismatch("cryptographicEvidence")
    );
    let request_digest = request.digest().expect("request digest");
    assert!(fixture
        .fs
        .volatile_bytes(
            &hosted_paths()
                .receipt_path(request_digest)
                .expect("receipt path")
        )
        .is_none());
}

#[test]
fn m6_witness_tampered_strict_payload_fails_signature_verification() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let parsed = parse_publication_note(&report.response.signed_note, 0).expect("note parses");
    let note_digest = sha384(&parsed.note_text);
    let pins = publication_pins();
    let (anchor_statement, anchor_signature) =
        strict_statement_and_signature(&fixture.anchor, &pins.identity, &note_digest, 1);
    let decoded = decode_test_strict_statement(&anchor_statement, &pins.identity, 1);
    let verifier = StrictSignatures;
    assert_eq!(
        verifier.verify_strict_witness_signature(
            &decoded,
            &anchor_statement,
            ALG_STRICT,
            &anchor_signature,
        ),
        Some(true)
    );
    let mut mutated_statement = anchor_statement.clone();
    if let Some(byte) = mutated_statement.last_mut() {
        *byte ^= 1;
    }
    let mutated_decoded = decode_test_strict_statement(&mutated_statement, &pins.identity, 1);
    assert_eq!(
        verifier.verify_strict_witness_signature(
            &mutated_decoded,
            &mutated_statement,
            ALG_STRICT,
            &anchor_signature,
        ),
        Some(false)
    );

    let (operator_four_anchor_statement, _) =
        strict_statement_and_signature(&fixture.anchor, &pins.identity, &note_digest, 4);
    let (_, operator_four_dependent_signature) =
        strict_statement_and_signature(&fixture.dependent, &pins.dependent, &note_digest, 4);
    let operator_four_anchor_decoded =
        decode_test_strict_statement(&operator_four_anchor_statement, &pins.identity, 4);
    assert_eq!(
        verifier.verify_strict_witness_signature(
            &operator_four_anchor_decoded,
            &operator_four_anchor_statement,
            ALG_STRICT,
            &operator_four_dependent_signature,
        ),
        Some(false)
    );

    let mut tampered = report.clone();
    if let Some(first_item) = tampered.response.strict_items.first_mut() {
        *first_item = strict_item(
            &operator_four_anchor_statement,
            &operator_four_dependent_signature,
        );
    }
    if let Some(anchor_head) = tampered.strict_heads.first_mut() {
        assert!(anchor_head.operators.remove(&[1; 16]));
        assert!(anchor_head.operators.insert([4; 16]));
    }
    let request = witness_request(b"tampered-strict-payload", &report);
    let error = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .open_request(&request)
            .expect("open tampered strict payload");
        service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &tampered,
                chain_links: &[],
            })
            .expect_err("strict payload substitution must fail signature verification")
    };
    assert_eq!(error, HostedWitnessError::StrictHeadMissing);
    let request_digest = request.digest().expect("request digest");
    assert!(fixture
        .fs
        .volatile_bytes(
            &hosted_paths()
                .receipt_path(request_digest)
                .expect("receipt path")
        )
        .is_none());
}

#[test]
fn m6_witness_split_or_missing_strict_heads_refuse_before_receipt() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let request = witness_request(b"strict-missing", &report);
    let mut missing = report.clone();
    missing.strict_heads.pop();
    {
        let mut service = coordinator(&mut fixture.fs);
        service.open_request(&request).expect("open");
        let error = service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &missing,
                chain_links: &[],
            })
            .expect_err("missing strict head");
        assert_eq!(error, HostedWitnessError::StrictHeadMissing);
    }

    let wrong_head_request = HostedWitnessRequest {
        publication: WitnessPublicationPin {
            tree_root: vec![0xee; 32],
            ..request.publication.clone()
        },
        ..request.clone()
    };
    let mismatch = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .complete_request(&HostedWitnessCompletion {
                request: &wrong_head_request,
                report: &report,
                chain_links: &[],
            })
            .expect_err("split publication head cannot use pooled evidence")
    };
    assert_eq!(mismatch, HostedWitnessError::ReportMismatch("treeRoot"));
}

#[test]
fn m6_witness_caller_asserted_prior_operator_set_blocks_new_receipt() {
    let mut fixture = fixture();
    let (_first_request, first_report, first_receipt) = open_and_complete(&mut fixture);
    let successor_report = publish_second_report(&mut fixture);
    let successor_request = witness_request(b"successor", &successor_report);
    let weak_link = WitnessChainLink {
        previous_tree_size: first_report.tree_size,
        previous_tree_root: first_report.tree_root.clone(),
        previous_operators: [[1; 16], [2; 16]].into_iter().collect(),
        evidence: first_receipt
            .encode_vec()
            .expect("verified prior receipt bytes"),
    };
    {
        let mut service = coordinator(&mut fixture.fs);
        service
            .open_request(&successor_request)
            .expect("open successor");
        let error = service
            .complete_request(&HostedWitnessCompletion {
                request: &successor_request,
                report: &successor_report,
                chain_links: &[weak_link],
            })
            .expect_err("intersection of one is below f+1");
        assert_eq!(error, HostedWitnessError::ChainInsufficient("operators"));
    }
    let successor_digest = successor_request.digest().expect("digest");
    assert!(fixture
        .fs
        .volatile_bytes(&hosted_paths().receipt_path(successor_digest).expect("path"))
        .is_none());
    assert_eq!(first_receipt.operators.len(), 3);
}

fn replay_receipt_offline(
    fixture: &Fixture,
    receipt: &pqvcs_server_core::hosted_witness::HostedWitnessReceipt,
) {
    let mut replay_fs = SimFs::new();
    let strict_refs: Vec<&[u8]> = receipt.strict_items.iter().map(Vec::as_slice).collect();
    let notes = note_keys();
    let outcome = {
        let mut publisher = quorum_publisher(&mut replay_fs);
        publisher
            .publish_signed_note(
                input(
                    &fixture.head,
                    &fixture.anchor,
                    &fixture.dependent,
                    &receipt.signed_note,
                    &strict_refs,
                ),
                verifiers(&notes),
            )
            .expect("offline receipt replay")
    };
    let WitnessQuorumOutcome::Published(report) = outcome else {
        panic!("fresh offline replay must validate and persist")
    };
    assert_eq!(report.operators, receipt.operators);
    assert_eq!(report.response.signed_note, receipt.signed_note);
    assert_eq!(report.response.strict_items, receipt.strict_items);
}

#[test]
fn m6_witness_positive_successor_includes_chain_link_evidence() {
    let mut fixture = fixture();
    let (_first_request, first_report, _first_receipt) = open_and_complete(&mut fixture);
    let successor_report = publish_second_report(&mut fixture);
    assert_eq!(successor_report.tree_size, 4);
    assert_ne!(successor_report.tree_root, first_report.tree_root);
    assert_eq!(
        first_report
            .operators
            .intersection(&successor_report.operators)
            .count(),
        2
    );
    let successor_request = witness_request(b"linked-successor", &successor_report);
    let link = WitnessChainLink {
        previous_tree_size: first_report.tree_size,
        previous_tree_root: first_report.tree_root.clone(),
        previous_operators: first_report.operators.clone(),
        evidence: _first_receipt
            .encode_vec()
            .expect("verified prior receipt bytes"),
    };
    let fabricated = WitnessChainLink {
        evidence: b"caller-asserted-verified-chain".to_vec(),
        ..link.clone()
    };
    let fabricated_error = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .open_request(&successor_request)
            .expect("open linked successor");
        service
            .complete_request(&HostedWitnessCompletion {
                request: &successor_request,
                report: &successor_report,
                chain_links: &[fabricated],
            })
            .expect_err("fabricated chain evidence must be rejected")
    };
    assert_eq!(
        fabricated_error,
        HostedWitnessError::ChainInsufficient("evidence")
    );
    let outcome = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .open_request(&successor_request)
            .expect("open linked successor");
        service
            .complete_request(&HostedWitnessCompletion {
                request: &successor_request,
                report: &successor_report,
                chain_links: &[link],
            })
            .expect("linked successor completion")
    };
    let HostedWitnessOutcome::AcceptedReceipt(receipt) = outcome else {
        panic!("valid chain link must complete")
    };
    assert_eq!(
        receipt.chain_link_evidence,
        vec![_first_receipt
            .encode_vec()
            .expect("verified prior receipt bytes")]
    );
}

#[test]
fn m6_witness_same_size_root_conflict_is_refused_before_allocation() {
    let mut fixture = fixture();
    let (_first_request, first_report, _first_receipt) = open_and_complete(&mut fixture);
    let state_before = fixture.fs.volatile_metadata(hosted_paths().state());
    let mut fork_report = first_report.clone();
    let byte = fork_report
        .tree_root
        .get_mut(0)
        .expect("tree root has a first byte");
    *byte ^= 1;
    fork_report.response.signed_note = signed_note(fork_report.tree_size, &fork_report.tree_root);
    let fork_request = witness_request(b"same-size-fork", &fork_report);
    let outcome = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .open_request(&fork_request)
            .expect("same-size fork outcome")
    };
    assert_eq!(outcome, HostedWitnessOutcome::Conflict("publicationHead"));
    let digest = fork_request.digest().expect("fork digest");
    assert!(fixture
        .fs
        .volatile_bytes(&hosted_paths().request_path(digest).expect("request path"))
        .is_none());
    assert_eq!(
        fixture.fs.volatile_metadata(hosted_paths().state()),
        state_before
    );
}

#[test]
fn m6_witness_restart_after_durable_write_recovers_same_receipt_bytes() {
    let mut fixture = fixture();
    let (request, report, receipt) = open_and_complete(&mut fixture);
    let receipt_bytes = receipt.encode_vec().expect("receipt bytes");
    fixture.fs.crash();
    let reconciliation = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .reconcile(&request.request_id)
            .expect("reconcile after restart")
    };
    assert!(matches!(
        reconciliation,
        HostedWitnessReconciliation::Complete(_)
    ));
    let retry = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &report,
                chain_links: &[],
            })
            .expect("retry after restart")
    };
    let HostedWitnessOutcome::InertRetry(recovered) = retry else {
        panic!("restart exact retry must recover first receipt")
    };
    assert_eq!(recovered.encode_vec().expect("bytes"), receipt_bytes);
    assert_eq!(recovered.receipt_digest, receipt.receipt_digest);
}

#[test]
fn m6_witness_lost_response_reconciles_durable_evidence_before_retry() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let request = witness_request(b"lost-response", &report);
    {
        let mut service = coordinator(&mut fixture.fs);
        service.open_request(&request).expect("open");
    }
    fixture
        .fs
        .inject_failure_after(SimStorageOperation::SyncDir, 1, StorageFailure::Timeout);
    let lost = {
        let mut service = coordinator(&mut fixture.fs);
        service.complete_request(&HostedWitnessCompletion {
            request: &request,
            report: &report,
            chain_links: &[],
        })
    };
    assert!(matches!(
        lost,
        Err(HostedWitnessError::Storage(StorageFailure::Timeout))
    ));
    fixture.fs.clear_failure(SimStorageOperation::SyncDir);
    fixture.fs.crash();
    let reconciliation = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .reconcile(&request.request_id)
            .expect("scoped reconciliation")
    };
    match reconciliation {
        HostedWitnessReconciliation::Pending { receipt_present } => assert!(receipt_present),
        HostedWitnessReconciliation::Complete(_) => {}
        other => panic!("unexpected reconciliation: {other:?}"),
    }
    let retry = {
        let mut service = coordinator(&mut fixture.fs);
        service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &report,
                chain_links: &[],
            })
            .expect("retry after reconciliation")
    };
    assert!(matches!(
        retry,
        HostedWitnessOutcome::AcceptedReceipt(_) | HostedWitnessOutcome::InertRetry(_)
    ));
}

#[test]
fn m6_witness_ninth_outstanding_request_is_refused_before_allocation() {
    let mut fs = SimFs::new();
    let base_root = vec![0x50; 32];
    for index in 0..8u8 {
        let mut report_root = base_root.clone();
        if let Some(first) = report_root.first_mut() {
            *first = index;
        }
        let publication = WitnessPublicationPin {
            origin: ORIGIN.to_vec(),
            tree_size: u64::from(index).saturating_add(1),
            tree_root: report_root,
            strict_heads: Vec::new(),
        };
        let request = HostedWitnessRequest {
            request_id: vec![b'r', index],
            policy: policy_pin(),
            roster: roster_pin(),
            publication,
        };
        let outcome = {
            let mut service = coordinator(&mut fs);
            service.open_request(&request).expect("bounded open")
        };
        assert!(matches!(
            outcome,
            HostedWitnessOutcome::AcceptedPending { .. }
        ));
    }
    let ninth = HostedWitnessRequest {
        request_id: b"ninth".to_vec(),
        policy: policy_pin(),
        roster: roster_pin(),
        publication: WitnessPublicationPin {
            origin: ORIGIN.to_vec(),
            tree_size: 99,
            tree_root: vec![0x99; 32],
            strict_heads: Vec::new(),
        },
    };
    let outcome = {
        let mut service = coordinator(&mut fs);
        service.open_request(&ninth).expect("ninth outcome")
    };
    assert_eq!(
        outcome,
        HostedWitnessOutcome::Incomplete {
            condition: "maxOutstandingWitnessRequests",
            next_action: "complete-or-reconcile-an-outstanding-request"
        }
    );
    assert!(fs
        .volatile_bytes(
            &hosted_paths()
                .request_path(ninth.digest().expect("digest"))
                .expect("path")
        )
        .is_none());
}

#[test]
fn m6_witness_nonzero_roster_epoch_exposes_m4_compatibility_gap_without_rewriting_history() {
    let mut fixture = fixture();
    let (_request, _report, receipt) = open_and_complete(&mut fixture);
    let receipt_bytes = receipt.encode_vec().expect("receipt bytes");
    let mut rotated = roster();
    rotated.epoch = 1;
    if let Some(operator) = rotated.operators.get_mut(3) {
        operator.note_keys = vec![b"n4+rotated".to_vec()];
    }
    let error = WitnessQuorumPins {
        publication: publication_pins(),
        roster: rotated,
        publisher_note_key: PUBLISHER.to_vec(),
    }
    .validate()
    .expect_err("M4 quorum publisher still admits only genesis epoch zero");
    assert_eq!(error, WitnessQuorumError::InvalidConfig("scope"));
    assert_eq!(receipt.roster.epoch, 0);
    assert_eq!(receipt.encode_vec().expect("history bytes"), receipt_bytes);
}

#[test]
fn m6_witness_rotation_recovers_old_receipt_and_binds_new_request_to_new_pins() {
    let mut fixture = fixture();
    let (old_request, _report, old_receipt) = open_and_complete(&mut fixture);
    let mut rotated_policy = policy_pin();
    rotated_policy.epoch = rotated_policy.epoch.saturating_add(1);
    rotated_policy.digest = [0x91; 48];
    let mut rotated_roster = roster_pin();
    rotated_roster.epoch = rotated_roster.epoch.saturating_add(1);
    rotated_roster.digest = [0x92; 48];
    let recovered = {
        let mut service = HostedWitnessCoordinator::new(
            &mut fixture.fs,
            hosted_paths(),
            hosted_scope(),
            rotated_policy.clone(),
            rotated_roster.clone(),
        )
        .expect("rotated coordinator");
        service
            .open_request(&old_request)
            .expect("recover historical receipt")
    };
    let HostedWitnessOutcome::InertRetry(receipt) = recovered else {
        panic!("historical receipt must remain replayable across rotation")
    };
    assert_eq!(*receipt, old_receipt);

    let mut new_request = old_request.clone();
    new_request.request_id = b"after-rotation".to_vec();
    new_request.policy = rotated_policy;
    new_request.roster = rotated_roster;
    new_request.publication.tree_size = new_request.publication.tree_size.saturating_add(1);
    new_request.publication.tree_root = vec![0x93; 32];
    let opened = {
        HostedWitnessCoordinator::new(
            &mut fixture.fs,
            hosted_paths(),
            hosted_scope(),
            new_request.policy.clone(),
            new_request.roster.clone(),
        )
        .expect("rotated coordinator")
        .open_request(&new_request)
        .expect("new rotated request")
    };
    assert!(matches!(
        opened,
        HostedWitnessOutcome::AcceptedPending { .. }
    ));
}

#[test]
fn m6_witness_work_budget_exhaustion_is_bounded_and_deterministic() {
    let mut budget = WitnessWorkBudget::new(10, 10_000).expect("budget");
    for _ in 0..MAX_WITNESS_SUBMISSION_ATTEMPTS {
        budget
            .submission_attempt(10)
            .expect("bounded submission attempt");
    }
    assert_eq!(
        budget.submission_attempt(10).expect_err("submission limit"),
        HostedWitnessError::WorkBudgetExceeded("submissionAttempts")
    );
    for _ in 0..MAX_WITNESS_POLL_ATTEMPTS {
        budget.poll(10, 20, 20).expect("bounded poll");
    }
    assert_eq!(
        budget.poll(10, 20, 20).expect_err("poll limit"),
        HostedWitnessError::WorkBudgetExceeded("pollAttempts")
    );
    assert_eq!(
        budget.poll(10, 1, 10).expect_err("lag limit"),
        HostedWitnessError::WorkBudgetExceeded("treeLag")
    );
    let mut deadline = WitnessWorkBudget::new(10, 11).expect("short deadline");
    assert_eq!(
        deadline.poll(11, 1, 1).expect_err("deadline"),
        HostedWitnessError::WorkBudgetExceeded("deadline")
    );
}

#[test]
fn m6_witness_storage_paths_round_trip_on_real_host_filesystem() {
    use std::fs;
    use std::path::PathBuf;

    let relative = format!(
        "target/m6-witness-portability-{}/objects/receipt",
        std::process::id()
    );
    let path = StoragePath::parse(relative.as_bytes()).expect("portable storage path");
    let mut native = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for segment in path.segments() {
        native.push(std::str::from_utf8(segment).expect("ASCII path segment"));
    }
    fs::create_dir_all(native.parent().expect("parent directory")).expect("create host path");
    fs::write(&native, b"windows-and-linux-path-roundtrip").expect("write host file");
    assert_eq!(
        fs::read(&native).expect("read host file"),
        b"windows-and-linux-path-roundtrip"
    );
    let root = native
        .parent()
        .and_then(std::path::Path::parent)
        .expect("test directory root");
    fs::remove_dir_all(root).expect("remove test files");
}

fn root32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    out
}

fn typed_sha384(digest_bytes: &[u8]) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: digest_bytes.to_vec(),
    }
}

fn reconciliation_pin() -> WitnessIntakeReconciliationPin {
    let roster = roster_pin();
    WitnessIntakeReconciliationPin {
        domain: DOMAIN,
        account: [0xa0; 16],
        origin: ORIGIN.to_vec(),
        roster_hash: roster.digest,
        roster_epoch: roster.epoch,
        roster_operators: roster.operators.iter().copied().collect(),
        quorum_q: 3,
        fault_f: 1,
        native_hash: HashAlg::Sha384,
        pair_max_age_ms: 100,
        check_max_age_ms: 50,
    }
}

fn reconciliation_paths() -> ReconciliationPaths {
    ReconciliationPaths::new(path("host/reconciliation-state.bin")).expect("reconciliation paths")
}

fn witnessed_pair_head(fixture: &Fixture, signed_note: &[u8]) -> WitnessedPairHead {
    let note = parse_publication_note(signed_note, 0).expect("publication note parses");
    let pins = publication_pins();
    let anchor_checkpoint = checkpoint_v2::decode(&fixture.anchor, &pins.profiles, &pins.identity)
        .expect("anchor checkpoint");
    let dependent_checkpoint =
        checkpoint_v2::decode(&fixture.dependent, &pins.profiles, &pins.dependent)
            .expect("dependent checkpoint");
    WitnessedPairHead {
        head: typed_sha384(&sha384(
            &fixture
                .head
                .encode(&publication_pins())
                .expect("head encodes"),
        )),
        heartbeat_serial: fixture.head.heartbeat_serial,
        publication_size: fixture.head.tree_size,
        publication_root: root32(&fixture.head.tree_root),
        publication_note_digest32: note.digest32,
        native_size: fixture.head.cut_size,
        native_root: fixture.head.cut_root.clone(),
        anchor_position: anchor_checkpoint.publication_position,
        anchor_payload: fixture.head.anchor_payload_id.clone(),
        dependent_position: dependent_checkpoint.publication_position,
        dependent_payload: fixture.head.dependent_payload_id.clone(),
        checkpoint_ms: fixture.head.checkpoint_ms,
        covered_through_ms: fixture.head.covered_through_ms,
    }
}

fn witness_gossip(
    pin: &WitnessIntakeReconciliationPin,
    head: &WitnessedPairHead,
    operator_index: usize,
) -> WitnessGossip {
    let operator = *pin
        .roster_operators
        .get(operator_index)
        .expect("operator index");
    let mut evidence_material = head.head.digest.clone();
    evidence_material.extend_from_slice(&operator);
    WitnessGossip {
        domain: pin.domain,
        origin: pin.origin.clone(),
        roster_hash: pin.roster_hash,
        roster_epoch: pin.roster_epoch,
        operator,
        evidence_id: typed_sha384(&sha384(&evidence_material)),
        head: head.clone(),
    }
}

fn pair_observation(
    pin: &WitnessIntakeReconciliationPin,
    head: &WitnessedPairHead,
) -> PairClockObservation {
    PairClockObservation {
        domain: pin.domain,
        origin: pin.origin.clone(),
        roster_hash: pin.roster_hash,
        roster_epoch: pin.roster_epoch,
        head: head.head.clone(),
        clocks: PublicationClockPins {
            complete_tree_size: head.publication_size,
            complete_tree_root: head.publication_root.to_vec(),
            covered_through_ms: head.covered_through_ms,
            checkpoint_ms: Some(head.checkpoint_ms),
            heartbeat_serial: Some(head.heartbeat_serial),
            next_idle_tick_ms: 60_000,
        },
    }
}

fn stale_check_quorum(
    pin: &WitnessIntakeReconciliationPin,
    head: &WitnessedPairHead,
) -> MonitorCheckQuorum {
    MonitorCheckQuorum {
        domain: pin.domain,
        account: pin.account,
        origin: pin.origin.clone(),
        roster_hash: pin.roster_hash,
        roster_epoch: pin.roster_epoch,
        note_digest32: head.publication_note_digest32,
        j_head: typed_sha384(&sha384(b"m6-journal-head")),
        cut_size: head.native_size,
        cut_root: head.native_root.clone(),
        policy: typed_sha384(&sha384(b"m6-policy")),
        interval: TimeIntervalMs::new(900, 920).expect("check interval"),
        operators: pin.roster_operators.iter().take(3).copied().collect(),
    }
}

fn portable_descriptor(name: &str, kind: &str, bytes: &[u8]) -> serde_json::Value {
    json!({
        "name": name,
        "kind": kind,
        "byteLength": bytes.len(),
        "sha384Hex": hex_string(&sha384(bytes)),
    })
}

#[test]
fn m6_witness_receipt_projects_into_portable_contract_integrated_smoke() {
    let mut fixture = fixture();
    let (request, _report, receipt) = open_and_complete(&mut fixture);
    let scope = hosted_scope();
    let portable_scope = PortableScope {
        team_id: scope.team_id.to_vec(),
        repository_id: scope.repository.repository_id,
        authority_journal_id: scope.authority_journal_id,
        target_log_id: scope.target_log_id,
        target: b"refs/heads/main".to_vec(),
    };
    let portable_policy = PortablePolicyPin {
        policy_id: receipt.policy.policy_id,
        epoch: receipt.policy.epoch,
        version: receipt.policy.version,
        digest: receipt.policy.digest,
    };
    let portable_roster = PortableRosterPin {
        digest: receipt.roster.digest,
        epoch: receipt.roster.epoch,
    };
    let head_bytes = fixture
        .head
        .encode(&publication_pins())
        .expect("publication head encodes");
    let portable_publication = PortablePublicationPin {
        head: sha384_array(&head_bytes),
        tree_size: receipt.publication.tree_size,
        root: root32(&receipt.publication.tree_root),
        origin: receipt.publication.origin.clone(),
    };
    let strict_head_hex: Vec<String> = receipt
        .publication
        .strict_heads
        .iter()
        .map(|head| hex_string(&head.digest))
        .collect();
    let roster_bytes = roster().encode().expect("roster bytes");
    let mut evidence = vec![
        portable_descriptor(
            "witness/notes/publication.txt",
            "signed-publication-note",
            &receipt.signed_note,
        ),
        portable_descriptor("witness/roster.bin", "witness-roster", &roster_bytes),
    ];
    for (index, item) in receipt.strict_items.iter().enumerate() {
        evidence.push(portable_descriptor(
            &format!("witness/strict/{index:02x}.bin"),
            "witness-strict-evidence",
            item,
        ));
    }
    evidence.sort_by_key(|item| {
        item.get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned()
    });
    let message = json!({
        "schema": WITNESS_CONTRACT_SCHEMA,
        "scope": {
            "teamIdHex": hex_string(&scope.team_id),
            "repositoryIdHex": hex_string(&scope.repository.repository_id),
            "repositoryFormat": scope.repository.format,
            "hashAlgorithm": "sha384",
            "signatureProfile": String::from_utf8_lossy(&scope.repository.signature_profile),
            "authorityJournalIdHex": hex_string(&scope.authority_journal_id),
            "targetLogIdHex": hex_string(&scope.target_log_id),
            "targetHex": hex_string(b"refs/heads/main"),
        },
        "outcome": {
            "token": "host-accepted",
            "requestIdHex": hex_string(&request.request_id),
            "missingCondition": "",
            "nextAction": "",
        },
        "state": "complete",
        "policy": {
            "idHex": hex_string(&portable_policy.policy_id),
            "epoch": portable_policy.epoch,
            "version": portable_policy.version,
            "digestHex": hex_string(&portable_policy.digest),
        },
        "roster": {
            "digestHex": hex_string(&portable_roster.digest),
            "epoch": portable_roster.epoch,
        },
        "publication": {
            "headHex": hex_string(&portable_publication.head),
            "treeSize": portable_publication.tree_size,
            "rootHex": hex_string(&portable_publication.root),
            "originHex": hex_string(&portable_publication.origin),
        },
        "strictHeadsHex": strict_head_hex,
        "evidence": evidence,
    });
    let contract = parse_witness_contract(
        &serde_json::to_vec(&message).expect("contract json"),
        &PortableWitnessExpectation {
            scope: &portable_scope,
            policy: &portable_policy,
            roster: &portable_roster,
            publication: &portable_publication,
        },
    )
    .expect("receipt projects into portable witness contract");
    assert_eq!(contract.state, PortableWitnessState::Complete);
    assert_eq!(contract.outcome.token, PortableOutcomeToken::HostAccepted);
    assert_eq!(contract.policy, portable_policy);
    assert_eq!(contract.roster, portable_roster);
    assert_eq!(
        contract.strict_heads.len(),
        receipt.publication.strict_heads.len()
    );
    assert_eq!(
        contract
            .evidence
            .iter()
            .filter(|item| item.kind
                == pqvcs_evidence_gate_adapter::portable::PortableObjectKind::SignedPublicationNote)
            .count(),
        1
    );
}

#[test]
fn m6_witness_lagging_exact_head_evidence_cannot_satisfy_newer_publication() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let mut request = witness_request(b"lagging-head", &report);
    request.publication.tree_size = request.publication.tree_size.saturating_add(1);
    {
        let mut service = coordinator(&mut fixture.fs);
        service.open_request(&request).expect("open newer subject");
        let error = service
            .complete_request(&HostedWitnessCompletion {
                request: &request,
                report: &report,
                chain_links: &[],
            })
            .expect_err("older exact-head evidence is lagging");
        assert_eq!(error, HostedWitnessError::ReportMismatch("treeSize"));
    }
    let digest = request.digest().expect("digest");
    assert!(fixture
        .fs
        .volatile_bytes(&hosted_paths().receipt_path(digest).expect("receipt path"))
        .is_none());
}

#[test]
fn m6_witness_second_component_key_does_not_count_as_another_operator() {
    let mut fixture = fixture();
    let note = signed_note_with_signers(
        fixture.head.tree_size,
        &fixture.head.tree_root,
        TWO_OPERATOR_NOTE_SIGNERS,
    );
    let strict = strict_items(&fixture, &note);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let notes = note_keys();
    let error = {
        let mut publisher = quorum_publisher(&mut fixture.fs);
        publisher
            .publish_signed_note(
                input(
                    &fixture.head,
                    &fixture.anchor,
                    &fixture.dependent,
                    &note,
                    &strict_refs,
                ),
                verifiers(&notes),
            )
            .expect_err("two component keys are still one operator")
    };
    assert_eq!(
        error,
        WitnessQuorumError::QuorumNotMet {
            required: 3,
            seen: 2
        }
    );
    assert!(fixture.fs.volatile_bytes(quorum_paths().state()).is_none());
}

fn control_preview(scope: &HostedScope) -> EnrollmentPreview {
    EnrollmentPreview::new(
        scope.clone(),
        [0x41; 48],
        BTreeSet::from([HostedGrant::WitnessSubmitter]),
        TransferChoices::none().with(TransferKind::WitnessOperations),
        BTreeSet::from([EvidenceClass::WitnessEvidence]),
        RetentionTerms {
            retention_ms: 1_209_600_000,
            cancellation_export_ms: 604_800_000,
        },
        roster_pin().digest,
    )
    .expect("control preview")
}

#[test]
fn m6_witness_scope_grant_is_enforced_before_execution_and_cross_team_is_denied() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let request = witness_request(b"scoped-witness", &report);
    let scope = hosted_scope();
    let principal = [0xcb; 16];
    let mut control = HostedScopeService::new();
    let enrolled = control.enroll(
        &HostedRequestId::new(b"enroll-alpha".to_vec()).expect("enrollment id"),
        control_preview(&scope),
        vec![(principal, BTreeSet::from([HostedGrant::WitnessSubmitter]))],
    );
    assert!(matches!(enrolled, Ok(HostOutcome::Accepted(_))));

    let request_bytes = request.encode_vec().expect("canonical request bytes");
    let caller = HostedCaller::enrolled(scope.team_id, principal);
    let control_outcome = control
        .submit_witness_request(
            caller,
            &scope,
            &HostedRequestId::new(request.request_id.clone()).expect("request id"),
            &request_bytes,
        )
        .expect("control-plane outcome");
    assert!(matches!(control_outcome, HostOutcome::Accepted(_)));

    let mutations_before = control.mutation_count(&scope);
    let cross_team = control
        .submit_witness_request(
            HostedCaller::enrolled([0xee; 16], principal),
            &scope,
            &HostedRequestId::new(b"cross-team".to_vec()).expect("request id"),
            &request_bytes,
        )
        .expect("cross-team outcome");
    assert!(matches!(cross_team, HostOutcome::DenyScope));
    assert_eq!(control.mutation_count(&scope), mutations_before);

    let outcome = {
        let mut service = coordinator(&mut fixture.fs);
        service.open_request(&request).expect("authorized open")
    };
    assert!(matches!(
        outcome,
        HostedWitnessOutcome::AcceptedPending { .. }
    ));
}

struct HostedConcurrentState<'a> {
    fs: &'a mut SimFs,
    advance_once: bool,
}

impl StorageFs for HostedConcurrentState<'_> {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.fs.read_at(path, offset, buf)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.fs.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.fs.create_exclusive(path, bytes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        if self.advance_once {
            self.advance_once = false;
            let state_path = hosted_paths().state().clone();
            let metadata = self.fs.stat(&state_path)?;
            let state_bytes = self
                .fs
                .volatile_bytes(&state_path)
                .expect("state visible before concurrent advance")
                .to_vec();
            self.fs.publish(
                &state_path,
                &state_bytes,
                PublishMode::ReplaceExpected {
                    generation: metadata.generation,
                    fence: metadata.fence,
                },
            )?;
            self.fs.sync_dir(&state_path.parent())?;
        }
        self.fs.publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.fs.sync_dir(path)
    }
}

#[test]
fn m6_witness_stale_writer_loses_compare_and_publish_without_overwrite() {
    let mut fixture = fixture();
    let report = publish_report(&mut fixture);
    let first = witness_request(b"first-state", &report);
    {
        let mut service = coordinator(&mut fixture.fs);
        service.open_request(&first).expect("initial state");
    }
    let before = fixture
        .fs
        .volatile_bytes(hosted_paths().state())
        .expect("state before race")
        .to_vec();
    let mut second = witness_request(b"stale-writer", &report);
    second.publication.tree_size = second.publication.tree_size.saturating_add(1);
    second.publication.tree_root = vec![0x77; 32];
    let error = {
        let storage = HostedConcurrentState {
            fs: &mut fixture.fs,
            advance_once: true,
        };
        let mut service = HostedWitnessCoordinator::new(
            storage,
            hosted_paths(),
            hosted_scope(),
            policy_pin(),
            roster_pin(),
        )
        .expect("coordinator");
        service
            .open_request(&second)
            .expect_err("stale writer must lose compare-and-publish")
    };
    assert!(matches!(
        error,
        HostedWitnessError::PublishConflict(StorageFailure::GenerationMismatch { .. })
    ));
    assert_eq!(
        fixture.fs.volatile_bytes(hosted_paths().state()),
        Some(before.as_slice())
    );
    assert!(fixture
        .fs
        .volatile_bytes(
            &hosted_paths()
                .request_path(second.digest().expect("digest"))
                .expect("request path")
        )
        .is_none());
}
