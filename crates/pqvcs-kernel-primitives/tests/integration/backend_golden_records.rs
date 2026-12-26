//! Golden vectors for signed record payloads (vectors/records/).
//!
//! Each case's inputs are read from the vector file, the payload is built
//! from them, and its encoding and Entry_IDs must equal the file byte for
//! byte. The expected bytes were produced outside the kernel. These files are
//! part of the open format spec: if this test fails, the format changed.

use crate::golden::header;
use crate::vector_file;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use pqvcs_kernel_primitives::crypto::{KeyId, PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel_primitives::delegation::delegation_covers;
use pqvcs_kernel_primitives::encoding::{Canonical, DomainTag};
use pqvcs_kernel_primitives::error::DelegationError;
use pqvcs_kernel_primitives::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel_primitives::record::{
    compute_use_key, previous_operation_hash, ActionRecord, ActionScope, ActionType,
    AgentChangeWarrant, ApprovalRecord, ApproverRole, Base, DelegationRecord, DelegationScope,
    HostedPolicyDecision, HostedPolicyRelease, IdentityChange, IdentityRecord,
    LocalOperationRecord, Payload, Signable, SignedRecord,
};
use vector_file::{be_u64, parse, Case};

fn opt(b: &[u8]) -> Option<Vec<u8>> {
    (!b.is_empty()).then(|| b.to_vec())
}

fn object_id(case: &Case, prefix: &str) -> ObjectId {
    let alg = HashAlgorithm::from_name(case.one(&format!("{prefix}_alg"))).unwrap();
    ObjectId::from_digest(alg, case.one(&format!("{prefix}_digest"))).unwrap()
}

fn object_ids(case: &Case, prefix: &str) -> Vec<ObjectId> {
    let algs = case.all(&format!("{prefix}_alg"));
    let digests = case.all(&format!("{prefix}_digest"));
    assert_eq!(algs.len(), digests.len(), "{}: {prefix}", case.id);
    algs.iter()
        .zip(&digests)
        .filter(|(a, _)| !a.is_empty())
        .map(|(a, d)| ObjectId::from_digest(HashAlgorithm::from_name(a).unwrap(), d).unwrap())
        .collect()
}

fn check<T: Signable + PartialEq + std::fmt::Debug>(case: &Case, payload: Payload<T>) {
    let enc = payload.encode().unwrap();
    assert_eq!(
        hex::encode(&enc),
        hex::encode(case.one("encoding")),
        "{}: encoding",
        case.id
    );
    assert_eq!(
        HashAlgorithm::Sha384.digest(&enc),
        case.one("sha384"),
        "{}",
        case.id
    );
    assert_eq!(
        HashAlgorithm::Sha512.digest(&enc),
        case.one("sha512"),
        "{}",
        case.id
    );
    assert_eq!(
        Payload::<T>::decode(&enc).unwrap(),
        payload,
        "{}: decode",
        case.id
    );
}

#[test]
fn action_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/records/action.txt"
    ));
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let base_id = case.one("base_entry_id");
        let record = ActionRecord {
            action_type: ActionType::from_code(case.u64("action_type")).unwrap(),
            actor: KeyId::from_slice(case.one("actor")).unwrap(),
            device: case.one("device").to_vec(),
            delegation: opt(case.one("delegation")),
            agent_run: opt(case.one("agent_run")),
            scope: ActionScope {
                repository: case.one("repository").to_vec(),
                paths: case.all("path").into_iter().map(<[u8]>::to_vec).collect(),
            },
            base: (!base_id.is_empty()).then(|| Base {
                index: case.u64("base_index"),
                entry_id: base_id.to_vec(),
            }),
            inputs: object_ids(case, "input"),
            outputs: object_ids(case, "output"),
            intent: object_ids(case, "intent").pop(),
            client_time: case.u64("client_time"),
        };
        check(
            case,
            Payload {
                header: header(case),
                record,
            },
        );
    }
}

/// A Typed_Public_Key from its two vector fields, rebuilt with the binding it names.
fn typed_key(case: &Case, alg_key: &str, key: &str) -> PublicKey {
    let alg = SigAlgorithm::from_id(case.one(alg_key)).unwrap();
    PublicKey::from_encoded(alg, case.one(key)).unwrap()
}

fn key_id(case: &Case, key: &str) -> KeyId {
    KeyId::from_slice(case.one(key)).unwrap()
}

#[test]
fn identity_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/records/identity.txt"
    ));
    assert_eq!(cases.len(), 6);
    let mut kinds = Vec::new();
    for case in &cases {
        let typed = || typed_key(case, "public_key_alg", "public_key");
        let compromise = match case.u64("compromise_flag") {
            0 => {
                assert_eq!(case.u64("compromise_time"), 0);
                None
            }
            1 => Some(case.u64("compromise_time")),
            other => panic!("{}: flag {other}", case.id),
        };
        let change = match case.u64("kind") {
            1 => IdentityChange::FirstDeviceEnrollment {
                public_key: typed(),
            },
            2 => IdentityChange::DeviceAddition {
                public_key: typed(),
            },
            3 => IdentityChange::Rotation {
                public_key: typed(),
                retired: key_id(case, "retired"),
            },
            4 => IdentityChange::Expiry,
            5 => IdentityChange::Revocation {
                suspected_compromise: compromise,
            },
            other => panic!("{}: kind {other}", case.id),
        };
        kinds.push(change.kind_code());
        let record = IdentityRecord {
            account: case.one("account").to_vec(),
            subject: key_id(case, "subject"),
            change,
            client_time: case.u64("client_time"),
        };
        check(
            case,
            Payload {
                header: header(case),
                record,
            },
        );
    }
    assert_eq!(kinds, [1, 2, 3, 4, 5, 5], "every kind is covered");
}

#[test]
fn approval_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/records/approval.txt"
    ));
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let record = ApprovalRecord {
            approved: case.one("approved").to_vec(),
            role: ApproverRole::from_code(case.u64("role")).unwrap(),
            client_time: case.u64("client_time"),
        };
        check(
            case,
            Payload {
                header: header(case),
                record,
            },
        );
    }
}

#[test]
fn delegation_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/records/delegation.txt"
    ));
    assert_eq!(cases.len(), 2);
    let mut saw_deny_case = false;
    for case in &cases {
        let mut scopes: Vec<DelegationScope> = Vec::new();
        for (k, v) in case.fields() {
            match k.as_str() {
                "scope" => scopes.push(DelegationScope {
                    repository: v.clone(),
                    patterns: vec![],
                    actions: vec![],
                }),
                "pattern" => scopes.last_mut().unwrap().patterns.push(v.clone()),
                "action" => scopes
                    .last_mut()
                    .unwrap()
                    .actions
                    .push(ActionType::from_code(be_u64(v)).unwrap()),
                _ => {}
            }
        }
        let record = DelegationRecord {
            delegator: key_id(case, "delegator"),
            agent_public_key: typed_key(case, "agent_public_key_alg", "agent_public_key"),
            workload: case.one("workload").to_vec(),
            agent_run: case.one("agent_run").to_vec(),
            scopes,
            not_before: case.u64("not_before"),
            expiry: case.u64("expiry"),
        };
        assert_eq!(record.expiry - record.not_before, 604_800_000);
        if case.id == "scoped-grant-with-deny" {
            saw_deny_case = true;
            let action_for = |paths: &[&[u8]]| ActionRecord {
                action_type: ActionType::Land,
                actor: record.delegator,
                device: record.workload.clone(),
                delegation: None,
                agent_run: Some(record.agent_run.clone()),
                scope: ActionScope {
                    repository: b"acme/widgets".to_vec(),
                    paths: paths.iter().map(|p| p.to_vec()).collect(),
                },
                base: None,
                inputs: vec![],
                outputs: vec![],
                intent: None,
                client_time: record.not_before,
            };
            assert_eq!(
                delegation_covers(
                    &record,
                    &action_for(&[b"src/lib.rs", b"src/a!b.rs"]),
                    record.not_before
                ),
                Ok(())
            );
            for denied in [
                b"secrets/api.key".as_slice(),
                b"secrets/nested/token.txt",
                b"secrets",
            ] {
                assert_eq!(
                    delegation_covers(&record, &action_for(&[denied]), record.not_before),
                    Err(DelegationError::NotCovered { reason: "paths" })
                );
            }
            assert_eq!(
                delegation_covers(
                    &record,
                    &action_for(&[b"src/lib.rs", b"secrets/api.key"]),
                    record.not_before
                ),
                Err(DelegationError::NotCovered { reason: "paths" })
            );
        }
        check(
            case,
            Payload {
                header: header(case),
                record,
            },
        );
    }
    assert!(saw_deny_case);
}

#[test]
fn local_operation_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/records/localop.txt"
    ));
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let record = LocalOperationRecord {
            operation_type: case.u64("operation_type"),
            repository: case.one("repository").to_vec(),
            signer: key_id(case, "signer"),
            delegation: opt(case.one("delegation")),
            agent_run: opt(case.one("agent_run")),
            previous: case.one("previous").to_vec(),
            inputs: object_ids(case, "input"),
            outputs: object_ids(case, "output"),
            client_time: case.u64("client_time"),
        };
        check(
            case,
            Payload {
                header: header(case),
                record,
            },
        );
    }
    // The chain (Requirements 12.2, 12.5): the first operation links to the zero
    // hash, the second to SHA-384 of the first's payload, whatever its signature.
    let alg = HashAlgorithm::Sha384;
    assert_eq!(cases[0].one("previous"), previous_operation_hash(None, alg));
    for sig in [vec![], vec![1; 4700]] {
        let first: SignedRecord<LocalOperationRecord> = SignedRecord::from_parts(
            cases[0].one("encoding").to_vec(),
            Signature::new(SigAlgorithm::MlDsa87, sig),
        );
        assert_eq!(
            cases[1].one("previous"),
            previous_operation_hash(Some(&first), alg)
        );
    }
    assert_eq!(cases[1].one("previous"), cases[0].one("sha384"));
}

#[test]
fn agent_change_warrant_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/records/agent-change-warrant.txt"
    ));
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let record = AgentChangeWarrant {
            warrant_id: case.one("warrant_id").to_vec(),
            nonce: case.one("nonce").to_vec(),
            repository: case.one("repository").to_vec(),
            branch_or_target: case.one("branch_or_target").to_vec(),
            run: case.one("run").to_vec(),
            delegation: case.one("delegation").to_vec(),
            agent_key: key_id(case, "agent"),
            delegator_key: key_id(case, "delegator"),
            action: ActionType::from_code(case.u64("action")).unwrap(),
            paths: case.all("path").into_iter().map(<[u8]>::to_vec).collect(),
            previous_revision: object_id(case, "previous_revision"),
            previous_tree: object_id(case, "previous_tree"),
            proposal: object_id(case, "proposal"),
            policy_digest: object_id(case, "policy_digest"),
            policy_epoch: case.u64("policy_epoch"),
            not_before: case.u64("not_before"),
            expiry: case.u64("expiry"),
            maximum_one_use_window: case.u64("maximum_one_use_window"),
            use_key: object_id(case, "use_id"),
        };
        assert_eq!(
            compute_use_key(
                record.use_key.alg(),
                &record.repository,
                &record.warrant_id,
                &record.proposal,
            )
            .unwrap(),
            record.use_key,
            "{}: use_key",
            case.id
        );
        check(
            case,
            Payload {
                header: header(case),
                record,
            },
        );
    }
}

#[test]
fn hosted_policy_release_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/records/hosted-policy-release.txt"
    ));
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let record = HostedPolicyRelease {
            team_id: case.one("team_id").to_vec(),
            repository: case.one("repository").to_vec(),
            branch_or_target: case.one("branch_or_target").to_vec(),
            policy_id: case.one("policy_id").to_vec(),
            epoch: case.u64("epoch"),
            version: case.u64("version"),
            policy_digest: case.one("policy_digest").to_vec(),
            predecessor_policy_digest: case.one("predecessor_policy_digest").to_vec(),
            policy_bytes: case.one("policy_bytes").to_vec(),
        };
        check(
            case,
            Payload {
                header: header(case),
                record,
            },
        );
    }
}

#[test]
fn hosted_policy_decision_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/records/hosted-policy-decision.txt"
    ));
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let record = HostedPolicyDecision {
            repository: case.one("repository").to_vec(),
            branch_or_target: case.one("branch_or_target").to_vec(),
            policy_id: case.one("policy_id").to_vec(),
            epoch: case.u64("epoch"),
            version: case.u64("version"),
            policy_digest: case.one("policy_digest").to_vec(),
            proposal_digest: case.one("proposal_digest").to_vec(),
            decision_frames: case
                .all("decision_frame")
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect(),
        };
        check(
            case,
            Payload {
                header: header(case),
                record,
            },
        );
    }
}

fn collect_vector_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_vector_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("txt") {
            out.push(path);
        }
    }
}

#[test]
fn all_domain_tags_have_golden_vectors() {
    let vectors_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../pqvcs-kernel/vectors");
    let mut files = Vec::new();
    collect_vector_files(&vectors_dir, &mut files);
    assert!(!files.is_empty(), "expected golden vector files");

    let tag_prefixes: Vec<(DomainTag, String)> = DomainTag::ALL
        .iter()
        .map(|&tag| {
            let mut raw = tag.name().as_bytes().to_vec();
            raw.push(0);
            (tag, hex::encode(raw))
        })
        .collect();

    let mut covered: BTreeSet<&'static str> = BTreeSet::new();
    for path in &files {
        let content = fs::read_to_string(path).unwrap();
        for line in content.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            if key == "tcId" {
                continue;
            }
            let value = value.trim();
            for (tag, prefix) in &tag_prefixes {
                if value.starts_with(prefix) {
                    covered.insert(tag.name());
                }
            }
        }
    }

    let missing: Vec<&str> = DomainTag::ALL
        .iter()
        .map(DomainTag::name)
        .filter(|name| !covered.contains(name))
        .collect();
    assert!(
        missing.is_empty(),
        "DomainTag::ALL entries missing golden vector files under crates/pqvcs-kernel/vectors/: {missing:?}"
    );
}
