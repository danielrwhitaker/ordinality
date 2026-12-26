//! M6-1.2 portable contract composition across policy, witness, inventory and review.

use pqvcs_evidence_gate_adapter::portable::{
    parse_inventory_contract, parse_policy_contract, parse_review_contract, parse_witness_contract,
    validate_portable_object_bytes, validate_proof_artifact, PortableInventoryExpectation,
    PortableInventoryPurpose, PortablePolicyExpectation, PortablePolicyPin, PortablePublicationPin,
    PortableReviewExpectation, PortableRosterPin, PortableScope, PortableWitnessExpectation,
    INVENTORY_CONTRACT_SCHEMA, POLICY_CONTRACT_SCHEMA, REVIEW_CONTRACT_SCHEMA,
    WITNESS_CONTRACT_SCHEMA,
};
use pqvcs_server_proofs::change_proof::{evaluate, sha384, ProofVerdict};
use serde_json::{json, Value};

const POSITIVE_PROOF: &[u8] =
    include_bytes!("../../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

use pqvcs_server_sim_test_support::encoding::hex;

fn hex48(byte: u8) -> String {
    hex(&[byte; 48])
}

fn hex32(byte: u8) -> String {
    hex(&[byte; 32])
}

fn hex16(byte: u8) -> String {
    hex(&[byte; 16])
}

fn scope() -> PortableScope {
    PortableScope {
        team_id: [0x01; 16].to_vec(),
        repository_id: [0x02; 16],
        authority_journal_id: [0x03; 16],
        target_log_id: [0x04; 16],
        target: b"refs/heads/main".to_vec(),
    }
}

fn scope_json() -> Value {
    json!({
        "teamIdHex": hex16(0x01),
        "repositoryIdHex": hex16(0x02),
        "repositoryFormat": 1,
        "hashAlgorithm": "sha384",
        "signatureProfile": "pqvcs-profile-strict-v1",
        "authorityJournalIdHex": hex16(0x03),
        "targetLogIdHex": hex16(0x04),
        "targetHex": hex(b"refs/heads/main"),
    })
}

fn policy() -> PortablePolicyPin {
    PortablePolicyPin {
        policy_id: [0x11; 48],
        epoch: 7,
        version: 3,
        digest: [0x12; 48],
    }
}

fn policy_json() -> Value {
    json!({
        "idHex": hex48(0x11),
        "epoch": 7,
        "version": 3,
        "digestHex": hex48(0x12),
    })
}

fn outcome_json() -> Value {
    json!({
        "token": "host-accepted",
        "requestIdHex": "aabbcc",
        "missingCondition": "",
        "nextAction": ""
    })
}

fn descriptor(name: &str, kind: &str, byte: u8, len: u64) -> Value {
    json!({
        "name": name,
        "kind": kind,
        "byteLength": len,
        "sha384Hex": hex48(byte),
    })
}

fn publication() -> PortablePublicationPin {
    PortablePublicationPin {
        head: [0x22; 48],
        tree_size: 9,
        root: [0x23; 32],
        origin: b"authority.example/private-c2sp".to_vec(),
    }
}

fn policy_message() -> Value {
    json!({
        "schema": POLICY_CONTRACT_SCHEMA,
        "scope": scope_json(),
        "outcome": outcome_json(),
        "policy": policy_json(),
        "predecessorPolicyDigestHex": hex48(0x13),
        "release": descriptor("policy/release.bin", "policy-release", 0x14, 512),
        "decisions": [descriptor("policy/decisions/00.bin", "policy-decision", 0x15, 256)],
    })
}

fn witness_message() -> Value {
    json!({
        "schema": WITNESS_CONTRACT_SCHEMA,
        "scope": scope_json(),
        "outcome": outcome_json(),
        "state": "complete",
        "policy": policy_json(),
        "roster": {"digestHex": hex48(0x21), "epoch": 4},
        "publication": {
            "headHex": hex48(0x22),
            "treeSize": 9,
            "rootHex": hex32(0x23),
            "originHex": hex(b"authority.example/private-c2sp"),
        },
        "strictHeadsHex": [hex48(0x31)],
        "evidence": [
            descriptor("witness/evidence/strict-00.bin", "witness-strict-evidence", 0x33, 128),
            descriptor("witness/notes/publication.txt", "signed-publication-note", 0x34, 512),
            descriptor("witness/roster.bin", "witness-roster", 0x35, 1024),
        ]
    })
}

fn inventory_message(proof_id: [u8; 48], proof_digest: [u8; 48], byte_len: u64) -> Value {
    json!({
        "schema": INVENTORY_CONTRACT_SCHEMA,
        "scope": scope_json(),
        "outcome": outcome_json(),
        "purpose": "export",
        "inventoryRevision": 12,
        "proofs": [{
            "proofIdHex": hex(&proof_id),
            "proofDigestHex": hex(&proof_digest),
            "byteLength": byte_len,
            "objectName": "proofs/change.ocp",
            "objects": [
                descriptor("objects/evidence.bin", "dependency", 0x43, 64),
                {
                    "name": "proofs/change.ocp",
                    "kind": "proof",
                    "byteLength": byte_len,
                    "sha384Hex": hex(&proof_id),
                },
            ],
        }],
        "reports": [],
        "verificationInputs": {
            "evaluationTimeMs": null,
            "objectRoots": ["objects"],
        },
    })
}

fn review_message() -> Value {
    json!({
        "schema": REVIEW_CONTRACT_SCHEMA,
        "scope": scope_json(),
        "outcome": outcome_json(),
        "subject": {
            "subjectIdHex": "a1b2",
            "kind": "accepted-proof",
            "proofDigestHex": hex48(0x51),
            "reportDigestHex": null,
            "publicationHeadHex": hex48(0x22),
            "policy": policy_json(),
            "gitMapping": {
                "refHex": hex(b"refs/heads/main"),
                "commitHex": hex(&[0x53; 20]),
                "treeHex": hex(&[0x54; 20]),
                "mappingDigestHex": hex48(0x55),
            },
            "state": "claimed",
            "reviewRevision": 1,
            "assigneeHex": "bb",
            "firstException": null,
        },
        "events": [{
            "action": "claim",
            "actorHex": "aa",
            "assigneeHex": "bb",
            "revision": 1,
            "serviceTimeMs": 100,
        }],
    })
}

#[test]
fn m6_contracts_compose_scoped_pins_and_preserve_m5_offline_verdict() {
    let scope = scope();
    let policy = policy();
    let predecessor = [0x13; 48];
    let policy_contract = parse_policy_contract(
        serde_json::to_vec(&policy_message()).unwrap().as_slice(),
        &PortablePolicyExpectation {
            scope: &scope,
            policy: &policy,
            predecessor_policy_digest: &predecessor,
        },
    )
    .expect("policy contract");

    let roster = PortableRosterPin {
        digest: [0x21; 48],
        epoch: 4,
    };
    let publication = publication();
    let witness_contract = parse_witness_contract(
        serde_json::to_vec(&witness_message()).unwrap().as_slice(),
        &PortableWitnessExpectation {
            scope: &scope,
            policy: &policy,
            roster: &roster,
            publication: &publication,
        },
    )
    .expect("witness contract");
    assert_eq!(witness_contract.policy, policy_contract.policy);

    let proof_id = sha384(POSITIVE_PROOF);
    let ProofVerdict::Accepted(accepted) = evaluate(POSITIVE_PROOF) else {
        panic!("positive M5 fixture verdict changed");
    };
    let artifact = validate_proof_artifact(
        POSITIVE_PROOF,
        &proof_id,
        &accepted.digests.change_proof_envelope,
    )
    .expect("canonical proof artifact");
    let proof_ids = [proof_id];
    let inventory_contract = parse_inventory_contract(
        serde_json::to_vec(&inventory_message(
            proof_id,
            artifact.proof_digest,
            artifact.byte_length,
        ))
        .unwrap()
        .as_slice(),
        &PortableInventoryExpectation {
            scope: &scope,
            purpose: PortableInventoryPurpose::Export,
            inventory_revision: 12,
            proof_ids: &proof_ids,
        },
    )
    .expect("inventory contract");
    assert_eq!(
        inventory_contract.proofs[0].pin.proof_digest,
        artifact.proof_digest
    );
    let proof_object = inventory_contract.proofs[0]
        .objects
        .iter()
        .find(|object| object.name == inventory_contract.proofs[0].object_name)
        .expect("proof object descriptor");
    validate_portable_object_bytes(POSITIVE_PROOF, proof_object)
        .expect("downloaded proof object matches inventory");

    let mut review = review_message();
    review["subject"]["proofDigestHex"] = json!(hex(&artifact.proof_digest));
    let review_contract = parse_review_contract(
        serde_json::to_vec(&review).unwrap().as_slice(),
        &PortableReviewExpectation {
            scope: &scope,
            subject_id: &[0xa1, 0xb2],
            policy: &policy,
        },
    )
    .expect("review contract");
    assert_eq!(
        review_contract.subject.publication_head,
        witness_contract.publication.head
    );
    assert_eq!(
        review_contract.subject.proof_digest.as_deref(),
        Some(artifact.proof_digest.as_slice())
    );
}

#[test]
fn m6_contracts_stop_when_a_cross_message_pin_or_proof_digest_changes() {
    let scope = scope();
    let policy = policy();
    let predecessor = [0x13; 48];
    assert!(parse_policy_contract(
        serde_json::to_vec(&policy_message()).unwrap().as_slice(),
        &PortablePolicyExpectation {
            scope: &scope,
            policy: &policy,
            predecessor_policy_digest: &predecessor,
        },
    )
    .is_ok());

    let proof_id = sha384(POSITIVE_PROOF);
    let ProofVerdict::Accepted(accepted) = evaluate(POSITIVE_PROOF) else {
        panic!("positive M5 fixture verdict changed");
    };
    let mut wrong_digest = accepted.digests.change_proof_envelope;
    wrong_digest[0] ^= 1;
    assert!(validate_proof_artifact(POSITIVE_PROOF, &proof_id, &wrong_digest).is_err());

    let mut wrong_id = proof_id;
    wrong_id[0] ^= 1;
    let inventory = inventory_message(
        wrong_id,
        accepted.digests.change_proof_envelope,
        POSITIVE_PROOF.len() as u64,
    );
    let proof_ids = [proof_id];
    assert!(parse_inventory_contract(
        serde_json::to_vec(&inventory).unwrap().as_slice(),
        &PortableInventoryExpectation {
            scope: &scope,
            purpose: PortableInventoryPurpose::Export,
            inventory_revision: 12,
            proof_ids: &proof_ids,
        },
    )
    .is_err());
    assert!(validate_proof_artifact(POSITIVE_PROOF, &proof_id, &wrong_digest).is_err());
}
