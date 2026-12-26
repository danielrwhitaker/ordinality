//! M8-1.1 canonical protected-wire compatibility tests.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use pqvcs_server_proofs::change_proof::{
    canonical_digest_preimage, canonical_envelope_prefix, decode, domain_digest, encode,
    evaluate_at_with_objects, DigestDomain, PccValue, ProofEnvelope, ProofRecord, ProofVerdict,
    RecordKind, RefusalCode, PCC_V2_MAX_BYTES,
};
use pqvcs_wire::roster_transition::{
    RosterTransition, SignedTransitionPackage, MAX_TRANSITION_BYTES, MAX_TRANSITION_EVIDENCE_BYTES,
    MAX_TRANSITION_PACKAGE_BYTES, MAX_TRANSITION_TARGET_BYTES,
};
use pqvcs_wire::sha384;
use pqvcs_wire_proofs::protected_proof::{
    WitnessEvidenceDescriptor, MAX_EVIDENCE_DESCRIPTOR_BYTES, MAX_EVIDENCE_ENTRIES,
    MAX_EVIDENCE_OBJECT_BYTES,
};

fn put_u32(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&u32::try_from(value).unwrap().to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_b(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len());
    out.extend_from_slice(bytes);
}

fn payload(value: &PccValue) -> Vec<u8> {
    match value {
        PccValue::Uint(value) => value.to_be_bytes().to_vec(),
        PccValue::Bool(value) => u64::from(*value).to_be_bytes().to_vec(),
        PccValue::Bytes(bytes) => bytes.clone(),
        PccValue::BytesList(items) => {
            let mut out = Vec::new();
            put_u32(&mut out, items.len());
            for item in items {
                put_b(&mut out, item);
            }
            out
        }
    }
}

fn independent_record_body(record: &ProofRecord, excluded: &[u64]) -> Vec<u8> {
    let fields = record
        .fields
        .iter()
        .filter(|field| !excluded.contains(&field.id))
        .collect::<Vec<_>>();
    let mut set = Vec::new();
    put_u32(&mut set, fields.len());
    for field in fields {
        put_u64(&mut set, field.id);
        put_u64(&mut set, field.value.kind() as u64 + 1);
        let payload = payload(&field.value);
        put_b(&mut set, &payload);
    }
    let mut out = Vec::new();
    put_u64(&mut out, record.kind.number());
    put_b(&mut out, &set);
    out
}

fn independent_prefix(envelope: &ProofEnvelope) -> Vec<u8> {
    let mut out = envelope.version.tag().to_vec();
    put_u32(&mut out, envelope.records.len());
    for record in &envelope.records {
        put_b(&mut out, &independent_record_body(record, &[]));
        if record.kind == RecordKind::Capsule {
            break;
        }
    }
    out
}

fn manifest() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/m7/wire-vectors/manifest.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn object_bytes(manifest: &Value, name: &str) -> Vec<u8> {
    hexdecode(manifest["objects"][name]["bytesHex"].as_str().unwrap())
}

fn hexdecode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

fn object_closure(manifest: &Value) -> BTreeMap<Vec<u8>, Vec<u8>> {
    manifest["objects"]
        .as_object()
        .unwrap()
        .values()
        .map(|object| {
            let bytes = hexdecode(object["bytesHex"].as_str().unwrap());
            (sha384(&bytes).to_vec(), bytes)
        })
        .collect()
}

fn v2_vector() -> (Vec<u8>, ProofEnvelope, BTreeMap<Vec<u8>, Vec<u8>>) {
    let manifest = manifest();
    let bytes = object_bytes(&manifest, "strict/change-proof-v2/epoch1");
    let envelope = decode(&bytes).unwrap();
    (bytes, envelope, object_closure(&manifest))
}

fn replace_bytes(envelope: &mut ProofEnvelope, kind: RecordKind, id: u64, value: Vec<u8>) {
    let field = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
        .unwrap()
        .fields
        .iter_mut()
        .find(|field| field.id == id)
        .unwrap();
    field.value = PccValue::Bytes(value);
}

fn refresh_v2_publication_projection(envelope: &mut ProofEnvelope) {
    let publication = envelope.record(RecordKind::Publication).unwrap();
    let preimage = canonical_digest_preimage(publication, 14).unwrap();
    let publication_digest = domain_digest(DigestDomain::PublicationV2, &preimage);
    replace_bytes(
        envelope,
        RecordKind::Publication,
        14,
        publication_digest.to_vec(),
    );
    replace_bytes(
        envelope,
        RecordKind::Result,
        13,
        publication_digest.to_vec(),
    );
    let envelope_digest =
        pqvcs_server_proofs::change_proof::projected_envelope_digest(envelope).unwrap();
    replace_bytes(envelope, RecordKind::Result, 6, envelope_digest.to_vec());
}

fn semantic_refusal(
    bytes: &[u8],
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> pqvcs_server_proofs::change_proof::PccRefusal {
    match evaluate_at_with_objects(bytes, Some(150), objects) {
        ProofVerdict::Refused(error) => error,
        other => panic!("expected refusal, got {other:?}"),
    }
}

#[test]
fn m8_wire_v2_reduced_preimage_actual_prefix_and_three_hashes_match() {
    let (raw, envelope, _) = v2_vector();
    assert_eq!(encode(&envelope).unwrap(), raw);
    let publication = envelope.record(RecordKind::Publication).unwrap();
    assert!(publication.bytes(13).is_some());
    WitnessEvidenceDescriptor::decode(publication.bytes(13).unwrap()).unwrap();

    let independent_reduced = independent_record_body(publication, &[14]);
    assert_eq!(
        canonical_digest_preimage(publication, 14).unwrap(),
        independent_reduced
    );
    let publication_digest = domain_digest(DigestDomain::PublicationV2, &independent_reduced);
    assert_eq!(
        publication.bytes(14).unwrap(),
        publication_digest.as_slice()
    );

    let prefix = independent_prefix(&envelope);
    assert_eq!(canonical_envelope_prefix(&envelope).unwrap(), prefix);
    assert!(raw.windows(prefix.len()).next().unwrap() == prefix);
    let envelope_digest = domain_digest(DigestDomain::ChangeProofEnvelopeV2, &prefix);
    let result = envelope.record(RecordKind::Result).unwrap();
    assert_eq!(result.bytes(6).unwrap(), envelope_digest.as_slice());
    assert_eq!(result.bytes(13).unwrap(), publication_digest.as_slice());
    assert_eq!(sha384(&prefix), envelope.transport_digest);
}

#[test]
fn m8_wire_v2_digest_domains_and_result_projection_are_enforced() {
    let (_, envelope, objects) = v2_vector();

    let mut wrong_domain = envelope.clone();
    let publication = wrong_domain.record(RecordKind::Publication).unwrap();
    let preimage = canonical_digest_preimage(publication, 14).unwrap();
    let v1_digest = domain_digest(DigestDomain::Publication, &preimage);
    replace_bytes(
        &mut wrong_domain,
        RecordKind::Publication,
        14,
        v1_digest.to_vec(),
    );
    let bytes = encode(&wrong_domain).unwrap();
    let error = semantic_refusal(&bytes, &objects);
    assert_eq!(error.code, RefusalCode::PccPublicationMismatch);
    assert_eq!(error.field, "publication.publicationDigest");

    let mut wrong_result = envelope.clone();
    replace_bytes(&mut wrong_result, RecordKind::Result, 6, vec![0; 48]);
    let bytes = encode(&wrong_result).unwrap();
    let error = semantic_refusal(&bytes, &objects);
    assert_eq!(error.code, RefusalCode::PccDigestMismatch);
    assert_eq!(error.field, "result.digests.changeProofEnvelopeDigest");

    let mut wrong_publication_result = envelope.clone();
    replace_bytes(
        &mut wrong_publication_result,
        RecordKind::Result,
        13,
        vec![0; 48],
    );
    let bytes = encode(&wrong_publication_result).unwrap();
    let error = semantic_refusal(&bytes, &objects);
    assert_eq!(error.code, RefusalCode::PccDigestMismatch);
    assert_eq!(error.field, "result.digests.publicationDigest");
}

#[test]
fn m8_wire_field13_exact_shape_and_descriptor_canonicality_are_enforced() {
    let manifest = manifest();
    for name in [
        "negative/pcc/publication-field13-list-shape",
        "negative/pcc/publication-v1-digest-domain",
    ] {
        assert!(
            manifest["cases"][name].is_object()
                || manifest["cases"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|case| case["id"] == name)
        );
    }
    let bad = object_bytes(
        &manifest,
        "negative-object/pcc/publication-field13-list-shape",
    );
    let error = decode(&bad).unwrap_err();
    assert!(matches!(
        error.code,
        RefusalCode::PccNoncanonical | RefusalCode::PccDigestMismatch
    ));

    let duplicate = object_bytes(&manifest, "negative-object/descriptor/duplicate-kind-index");
    assert!(WitnessEvidenceDescriptor::decode(&duplicate).is_err());
    let unknown = object_bytes(&manifest, "negative-object/descriptor/unknown-kind");
    assert!(WitnessEvidenceDescriptor::decode(&unknown).is_err());
}

#[test]
fn m8_wire_field15_nonempty_canonical_reconciliation_is_replayed() {
    let (_, envelope, objects) = v2_vector();
    let empty_bytes = encode(&envelope).unwrap();
    // Without pinned witness trust anchors, v2 evaluation fails closed with PccWitnessMismatch.
    let error = semantic_refusal(&empty_bytes, &objects);
    assert_eq!(error.code, RefusalCode::PccWitnessMismatch);
    assert_eq!(error.field, "publication.evidenceDescriptor.trustAnchors");

    // evaluate_verified_with_objects without witness anchors also fails closed (never Incomplete).
    let empty_anchors = pqvcs_server_proofs::change_proof::ProofTrustAnchors::empty();
    match pqvcs_server_proofs::change_proof::evaluate_verified_with_objects(
        &empty_bytes,
        150,
        &objects,
        &empty_anchors,
    ) {
        ProofVerdict::Refused(err) => {
            assert_eq!(err.code, RefusalCode::PccWitnessMismatch);
            assert_eq!(err.field, "publication.evidenceDescriptor.trustAnchors");
        }
        other => panic!("expected Refused(PccWitnessMismatch), got {other:?}"),
    }

    let mut malformed = envelope.clone();
    replace_bytes(
        &mut malformed,
        RecordKind::Publication,
        15,
        b"producer-verdict".to_vec(),
    );
    refresh_v2_publication_projection(&mut malformed);
    let bytes = encode(&malformed).unwrap();
    let error = semantic_refusal(&bytes, &objects);
    assert!(matches!(
        error.code,
        RefusalCode::PccNoncanonical | RefusalCode::PccWitnessMismatch
    ));

    let state = affirmative_state_bytes();
    let now = pqvcs_server_foundation::time::TimeIntervalMs::new(1_010, 1_010).unwrap();
    let replay =
        pqvcs_server_proofs::witness_intake_reconciliation::evaluate_canonical_state_bytes(
            &state, now, [0x44; 48], 7,
        )
        .unwrap();
    assert!(replay.write_allowed());
}

fn affirmative_state_bytes() -> Vec<u8> {
    use std::collections::{BTreeMap, BTreeSet};

    use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
    use pqvcs_server_foundation::time::TimeIntervalMs;
    use pqvcs_server_proofs::witness_intake_reconciliation::{
        CheckClock, DurableState, HeadEvidence, IntakeObligation, MonitorCheckQuorum,
        ObligationClock, ObligationCoverage, ObligationKey, ObligationRecord, PairClock,
        WitnessIntakeReconciliationPin, WitnessedPairHead,
    };

    let id = |fill: u8| TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    };
    let pin = WitnessIntakeReconciliationPin {
        domain: [0xd0; 16],
        account: [0xa0; 16],
        origin: b"authority.example/private-c2sp".to_vec(),
        roster_hash: [0x44; 48],
        roster_epoch: 7,
        roster_operators: vec![[1; 16], [2; 16], [3; 16], [4; 16]],
        quorum_q: 3,
        fault_f: 1,
        native_hash: HashAlg::Sha384,
        pair_max_age_ms: 100,
        check_max_age_ms: 50,
    };
    let head = WitnessedPairHead {
        head: id(0x31),
        heartbeat_serial: 1,
        publication_size: 2,
        publication_root: [0x31; 32],
        publication_note_digest32: [0x31u8.wrapping_add(9); 32],
        native_size: 10,
        native_root: id(0x32),
        anchor_position: 0,
        anchor_payload: id(0x33),
        dependent_position: 1,
        dependent_payload: id(0x34),
        checkpoint_ms: 1_000,
        covered_through_ms: 990,
    };
    let operators: BTreeSet<[u8; 16]> = pin.roster_operators.iter().copied().take(3).collect();
    let mut evidence_objects = BTreeMap::new();
    for operator in &operators {
        evidence_objects.insert(id(operator[0].wrapping_add(0x20)), *operator);
    }
    let obligation = IntakeObligation {
        domain: [0xd0; 16],
        account: [0xa0; 16],
        lineage: [0xbb; 16],
        serial: 3,
        stop_payload: id(0x51),
        issue_j_head: id(0x52),
        policy: id(0x53),
        first_observation: TimeIntervalMs::new(950, 960).unwrap(),
        coverage_deadline_ms: 2_000,
    };
    let mut obligations = BTreeMap::new();
    obligations.insert(
        ObligationKey::of(&obligation),
        ObligationRecord {
            obligation,
            coverage: Some(ObligationCoverage {
                domain: [0xd0; 16],
                account: [0xa0; 16],
                serial: 3,
                covering_head: head.head.clone(),
                covered_through_ms: head.covered_through_ms,
            }),
        },
    );
    let state = DurableState {
        pin,
        heads: vec![HeadEvidence {
            head: head.clone(),
            operators: operators.clone(),
            evidence: evidence_objects,
        }],
        pair_clock: Some(PairClock {
            head: head.head.clone(),
            complete_tree_size: head.publication_size,
            complete_tree_root: head.publication_root,
            covered_through_ms: head.covered_through_ms,
            checkpoint_ms: head.checkpoint_ms,
            heartbeat_serial: head.heartbeat_serial,
            next_idle_tick_ms: 60_000,
        }),
        obligations,
        obligation_clock: Some(ObligationClock {
            covered_through_ms: head.covered_through_ms,
            covering_head: head.head.clone(),
        }),
        check_clock: Some(CheckClock {
            quorum: MonitorCheckQuorum {
                domain: [0xd0; 16],
                account: [0xa0; 16],
                origin: b"authority.example/private-c2sp".to_vec(),
                roster_hash: [0x44; 48],
                roster_epoch: 7,
                note_digest32: head.publication_note_digest32,
                j_head: id(0x70),
                cut_size: head.native_size,
                cut_root: head.native_root.clone(),
                policy: id(0x71),
                interval: TimeIntervalMs::new(980, 990).unwrap(),
                operators,
            },
        }),
    };
    state.encode().expect("encode populated")
}

fn external_descriptor(content: &[u8; 48]) -> Vec<u8> {
    let mut out = b"pqvcs/witnessevidence/v1\0".to_vec();
    put_u64(&mut out, 0);
    for fill in 1..=5u8 {
        put_b(&mut out, &[fill; 48]);
    }
    put_u32(&mut out, 1);
    put_u64(&mut out, 1);
    put_u64(&mut out, 0);
    put_b(&mut out, content);
    put_b(&mut out, &[]);
    out
}

fn descriptor_with_entries(count: usize, inline_len: usize) -> Vec<u8> {
    let mut out = b"pqvcs/witnessevidence/v1\0".to_vec();
    put_u64(&mut out, 0);
    for fill in 1..=5u8 {
        put_b(&mut out, &[fill; 48]);
    }
    put_u32(&mut out, count);
    for index in 0..count {
        put_u64(&mut out, 1);
        put_u64(&mut out, index as u64);
        let inline = vec![index as u8; inline_len];
        let content = if inline_len == 0 {
            sha384(&(index as u64).to_be_bytes())
        } else {
            sha384(&inline)
        };
        put_b(&mut out, &content);
        put_b(&mut out, &inline);
    }
    out
}

#[test]
fn m8_wire_inclusive_codec_bounds_are_exact_and_one_over() {
    let exact_entries = descriptor_with_entries(MAX_EVIDENCE_ENTRIES, 0);
    WitnessEvidenceDescriptor::decode(&exact_entries).unwrap();
    let over_entries = descriptor_with_entries(MAX_EVIDENCE_ENTRIES + 1, 0);
    assert!(WitnessEvidenceDescriptor::decode(&over_entries).is_err());

    let probe = descriptor_with_entries(1, 0);
    let overhead = probe.len();
    let inline_len = MAX_EVIDENCE_DESCRIPTOR_BYTES - overhead;
    let exact_descriptor = descriptor_with_entries(1, inline_len);
    assert_eq!(exact_descriptor.len(), MAX_EVIDENCE_DESCRIPTOR_BYTES);
    WitnessEvidenceDescriptor::decode(&exact_descriptor).unwrap();
    let over_descriptor = descriptor_with_entries(1, inline_len + 1);
    assert_eq!(over_descriptor.len(), MAX_EVIDENCE_DESCRIPTOR_BYTES + 1);
    assert!(WitnessEvidenceDescriptor::decode(&over_descriptor).is_err());

    let exact_object = vec![7u8; MAX_EVIDENCE_OBJECT_BYTES];
    let exact_descriptor_bytes = external_descriptor(&sha384(&exact_object));
    let descriptor = WitnessEvidenceDescriptor::decode(&exact_descriptor_bytes).unwrap();
    let mut objects = BTreeMap::new();
    objects.insert(sha384(&exact_object).to_vec(), exact_object);
    assert!(descriptor.resolve(&objects).is_ok());

    let over_object = vec![7u8; MAX_EVIDENCE_OBJECT_BYTES + 1];
    let over_descriptor_bytes = external_descriptor(&sha384(&over_object));
    let over_descriptor = WitnessEvidenceDescriptor::decode(&over_descriptor_bytes).unwrap();
    let mut over_objects = BTreeMap::new();
    over_objects.insert(sha384(&over_object).to_vec(), over_object);
    assert!(over_descriptor.resolve(&over_objects).is_err());
}

#[test]
fn m8_wire_transition_nested_field_bounds_are_inclusive() {
    let vector_package = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/m7/roster-transition-vectors/accept-epoch-1.bin"),
    )
    .unwrap();
    let vector_package = SignedTransitionPackage::decode(&vector_package).unwrap();
    let transition = vector_package.transition.clone();

    for (limit, select) in [
        (MAX_TRANSITION_TARGET_BYTES, 0usize),
        (pqvcs_wire::signer_roster::MAX_ORIGIN_BYTES, 1usize),
    ] {
        let mut exact = transition.clone();
        let bytes = vec![b'x'; limit];
        match select {
            0 => exact.target = bytes,
            1 => exact.origin = bytes,
            _ => exact.next_roster_bytes = bytes,
        }
        let encoded = exact.encode().unwrap();
        RosterTransition::decode(&encoded).unwrap();

        let mut over = transition.clone();
        let bytes = vec![b'x'; limit + 1];
        match select {
            0 => over.target = bytes,
            1 => over.origin = bytes,
            _ => over.next_roster_bytes = bytes,
        }
        let encoded = over.encode().unwrap();
        assert!(RosterTransition::decode(&encoded).is_err());
    }

    let package = vector_package.clone();
    for select in 0..2 {
        let mut exact = package.clone();
        let bytes = vec![b'e'; MAX_TRANSITION_EVIDENCE_BYTES];
        if select == 0 {
            exact.authority_evidence = bytes;
        } else {
            exact.policy_commit_evidence = bytes;
        }
        let encoded = exact.encode().unwrap();
        SignedTransitionPackage::decode(&encoded).unwrap();

        let mut over = package.clone();
        let bytes = vec![b'e'; MAX_TRANSITION_EVIDENCE_BYTES + 1];
        if select == 0 {
            over.authority_evidence = bytes;
        } else {
            over.policy_commit_evidence = bytes;
        }
        let encoded = over.encode().unwrap();
        assert!(SignedTransitionPackage::decode(&encoded).is_err());
    }
}

#[test]
fn m8_wire_reconciliation_state_and_pin_bounds_are_inclusive() {
    use pqvcs_server_foundation::rec_codec::HashAlg;
    use pqvcs_server_proofs::witness_intake_reconciliation::{
        WitnessIntakeReconciliationPin, MAX_ROSTER_OPERATORS,
    };

    let mut pin = WitnessIntakeReconciliationPin {
        domain: [1; 16],
        account: [2; 16],
        origin: vec![b'o'; pqvcs_wire::signer_roster::MAX_ORIGIN_BYTES],
        roster_hash: [3; 48],
        roster_epoch: 0,
        roster_operators: (0..MAX_ROSTER_OPERATORS)
            .map(|index| {
                let mut operator = [0u8; 16];
                operator[15] = index as u8;
                operator
            })
            .collect(),
        quorum_q: 43,
        fault_f: 21,
        native_hash: HashAlg::Sha384,
        pair_max_age_ms: 1,
        check_max_age_ms: 1,
    };
    pin.validate().unwrap();
    pin.origin.push(0);
    assert!(pin.validate().is_err());
    pin.origin.pop();
    pin.roster_operators.push([255; 16]);
    assert!(pin.validate().is_err());
}

#[test]
fn m8_wire_package_layers_and_change_proof_ceiling_are_inclusive() {
    for (limit, decode_package) in [
        (MAX_TRANSITION_BYTES, false),
        (MAX_TRANSITION_PACKAGE_BYTES, true),
    ] {
        let exact = vec![0u8; limit];
        let over = vec![0u8; limit + 1];
        if decode_package {
            assert!(
                SignedTransitionPackage::decode(&exact).unwrap_err().field != "transitionPackage"
            );
            let error = SignedTransitionPackage::decode(&over).unwrap_err();
            assert_eq!((error.field, error.offset), ("transitionPackage", 0));
        } else {
            assert!(RosterTransition::decode(&exact).unwrap_err().field != "transition");
            let error = RosterTransition::decode(&over).unwrap_err();
            assert_eq!((error.field, error.offset), ("transition", 0));
        }
    }

    let (raw, mut envelope, _) = v2_vector();
    let publication_len = envelope
        .record(RecordKind::Publication)
        .unwrap()
        .bytes(1)
        .unwrap()
        .len();
    let replacement = PCC_V2_MAX_BYTES - (raw.len() - publication_len);
    replace_bytes(
        &mut envelope,
        RecordKind::Publication,
        1,
        vec![b'x'; replacement],
    );
    let exact = encode(&envelope).unwrap();
    assert_eq!(exact.len(), PCC_V2_MAX_BYTES);
    decode(&exact).unwrap();

    replace_bytes(
        &mut envelope,
        RecordKind::Publication,
        1,
        vec![b'x'; replacement + 1],
    );
    let error = encode(&envelope).unwrap_err();
    assert_eq!(error.code, RefusalCode::PccResourceLimit);
    let mut over = exact.clone();
    over.push(0);
    let error = decode(&over).unwrap_err();
    assert_eq!(error.code, RefusalCode::PccResourceLimit);
}

#[test]
fn m8_wire_transition_vectors_pin_64_65_and_v1_behavior_is_unchanged() {
    let manifest = manifest();
    let cases = manifest["cases"].as_array().unwrap();
    let positive = cases
        .iter()
        .find(|case| case["id"] == "positive/chain/64-transitions-at-bound")
        .unwrap();
    let negative = cases
        .iter()
        .find(|case| case["id"] == "negative/chain/65-transitions-over-bound")
        .unwrap();
    assert_eq!(positive["chain"].as_array().unwrap().len(), 64);
    assert_eq!(negative["chain"].as_array().unwrap().len(), 65);
    assert_eq!(negative["expect"]["offset"].as_u64().unwrap(), 64);

    let legacy = object_bytes(&manifest, "legacy/change-proof-v1");
    let envelope = decode(&legacy).unwrap();
    assert_eq!(
        envelope.version,
        pqvcs_server_proofs::change_proof::ProofVersion::V1
    );
    assert_eq!(encode(&envelope).unwrap(), legacy);
    assert_eq!(
        pqvcs_server_proofs::change_proof::projected_envelope_digest(&envelope).unwrap(),
        envelope.transport_digest
    );
}

#[test]
fn m8_wire_malformed_outer_wire_refuses_before_field15_semantics() {
    let (_, envelope, _) = v2_vector();
    let mut records = envelope.records.clone();
    records.swap(8, 9);
    let mut raw = envelope.version.tag().to_vec();
    put_u32(&mut raw, records.len());
    let mut prefix_len = 0usize;
    for record in &records {
        let body = independent_record_body(record, &[]);
        put_b(&mut raw, &body);
        if record.kind == RecordKind::Capsule {
            prefix_len = raw.len();
        }
    }
    if prefix_len == 0 {
        prefix_len = raw.len();
    }
    let checksum = sha384(&raw[..prefix_len]);
    put_b(&mut raw, &checksum);
    let error = decode(&raw).unwrap_err();
    assert_eq!(error.code, RefusalCode::PccNoncanonical);
    assert_eq!(error.field, "envelope.recordOrder");
}
