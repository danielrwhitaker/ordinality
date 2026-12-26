use pqvcs_server_foundation::rec_codec::Ctx;
use pqvcs_server_identity::hard_authorization::PolicyDecision;
use pqvcs_server_identity::verify::{
    FreshnessStatus, IntegrityStatus, StrictWitnessStatus, TimeTier, WitnessQuorumStatus,
};
use pqvcs_server_ops::merge::{
    merge_base_set, MergeInput, MergeOutcome, MergedTree, TreeSnapshot, MERGE_ENGINE_ID,
    MERGE_ENGINE_VERSION,
};
use pqvcs_server_ops::merge_conflict::MergeConflict as MergeConflictObject;
use pqvcs_server_proofs::proof_composition::{
    ProofCompositionObservations, ProofCompositionRequirements, ProofSubjectPin,
    ValidatedProofSection,
};
use std::collections::BTreeSet;

use pqvcs_server_foundation::rec_codec::{put_b, put_id, put_n, put_u64, HashAlg, TypedId};
use pqvcs_server_ops::merge::{BaseSnapshot, MergeLimits, TreeEntry, TreeObjectMode};
use pqvcs_server_proofs::change_proof::{
    capture_integration, check_integration_facts, check_witness_intake_reconciliation,
    compute_evidence_digest, decode, domain_digest, durability_digest, durability_record, encode,
    encode_record_body, evaluate, evaluate_at, evaluate_decoded, evaluate_pcc, fixed16,
    integration_digest, integration_record, list_field, missing_dependencies,
    projected_envelope_digest, proposal_digest, proposal_record, publication_digest,
    publication_record, record_field, repository_record, sha384, use_key, Digest384, DigestDomain,
    DurabilityRecordFields, IntegrationCaptureInput, IntegrationConflictContext,
    IntegrationRecordFields, IntegrationTreeHash, MissingDependency, PccAuthorizationFacts,
    PccDecisionOutcome, PccDurabilityFacts, PccDurabilityOutcome, PccEvaluationInput, PccField,
    PccIntegrationEvaluation, PccPolicyEvaluation, PccPublicationFacts, PccPublicationOutcome,
    PccRefusal, PccValue, PccWarrantDecision, ProofEnvelope, ProofRecord, ProofVerdict,
    ProofVersion, ProposalRecordFields, PublicationRecordFields, RecordKind, RefusalCode,
    RepositoryRecordFields, AGENT_CHANGE_WARRANT_SCHEMA, A_ACTION_TYPE, A_AGENT_RUN_ID, A_DECISION,
    A_DELEGATION_BYTES, A_DELEGATION_ID, A_DIGEST, CHANGE_PROOF_SCHEMA, CHANGE_PROOF_TAG, C_BYTES,
    C_CAPSULE_DIGEST, C_KIND, C_REQUESTED_PROFILE, DURABILITY_FIELDS, D_APPEND_OPERATION_ID,
    D_DIGEST, D_OPERATION_ID, H_FORMAT, H_HASH_ALGORITHM, H_PROFILE, H_REPOSITORY_ID, H_SCHEMA,
    I_BASE_TREE, I_DIGEST, I_INTEGRATED_RESULT_ID, I_INTEGRATED_TREE, PCC_MAX_OBJECTS,
    PCC_MAX_PATHS, POLICY_BYTES, POLICY_DIGEST, POLICY_EPOCH, PUBLICATION_FIELDS, PUB_DIGEST,
    PUB_MAPPING_RECORD, PUB_ORDINAL_HEAD, P_AGENT_RUN_ID, P_CHANGE_ID, P_DELEGATION_ID, P_DIGEST,
    P_INPUT_OBJECTS, P_OUTPUT_OBJECTS, P_PATHS, REPOSITORY_FIELDS, R_GIT_MAPPING,
    R_GIT_ORDINAL_REVISION, R_GIT_PRESENT, R_PREVIOUS_REVISION, R_PREVIOUS_TREE, R_REPOSITORY_ID,
    STRICT_PROFILE, W_ACTION, W_DELEGATION_ID, W_DIGEST, W_EXPIRY, W_ID, W_NOT_BEFORE, W_PATHS,
    W_POLICY_DIGEST, W_POLICY_EPOCH, W_PRESENT, W_PREVIOUS_REVISION, W_PREVIOUS_TREE,
    W_PROPOSAL_DIGEST, W_REPOSITORY_ID, W_RUN_ID, W_SCHEMA, W_USE_KEY,
};
use pqvcs_server_proofs::witness_intake_reconciliation::{
    ProtectedWriteEvaluation, ProtectedWriteRefusal, ReconciliationClockStatus,
};

fn patterned(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| {
            let mixer = (index as u8).wrapping_mul(31).wrapping_add(7);
            seed ^ mixer
        })
        .collect()
}

fn id48(seed: u8) -> Vec<u8> {
    patterned(seed, 48)
}

fn uint(id: u64, value: u64) -> PccField {
    PccField {
        id,
        value: PccValue::Uint(value),
    }
}

fn boolean(id: u64, value: bool) -> PccField {
    PccField {
        id,
        value: PccValue::Bool(value),
    }
}

fn bytes(id: u64, value: impl Into<Vec<u8>>) -> PccField {
    PccField {
        id,
        value: PccValue::Bytes(value.into()),
    }
}

fn list(id: u64, value: Vec<Vec<u8>>) -> PccField {
    PccField {
        id,
        value: PccValue::BytesList(value),
    }
}

fn typed_id(digest: Vec<u8>) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest,
    }
}

fn integration_mode_tag(mode: TreeObjectMode) -> u8 {
    match mode {
        TreeObjectMode::Blob => 1,
        TreeObjectMode::Executable => 2,
        TreeObjectMode::Symlink => 3,
        TreeObjectMode::GitLink => 4,
        TreeObjectMode::Directory => 5,
    }
}

fn push_test_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn canonical_test_input_tree(tree: &TreeSnapshot) -> Vec<u8> {
    let mut out = b"integration-test-input-tree".to_vec();
    for (path, entry) in tree.entries() {
        push_test_bytes(&mut out, path);
        out.push(integration_mode_tag(entry.mode));
        push_test_bytes(&mut out, &entry.object_digest);
        push_test_bytes(&mut out, &entry.bytes);
    }
    out
}

fn canonical_test_merged_tree(tree: &MergedTree) -> Vec<u8> {
    let mut out = b"integration-test-merged-tree".to_vec();
    for (path, entry) in tree.entries() {
        push_test_bytes(&mut out, path);
        out.push(integration_mode_tag(entry.mode));
        push_test_bytes(&mut out, &entry.bytes);
    }
    out
}

struct TestIntegrationTreeHash;

impl IntegrationTreeHash for TestIntegrationTreeHash {
    fn input_tree_digest(&self, tree: &TreeSnapshot) -> Vec<u8> {
        sha384(&canonical_test_input_tree(tree)).to_vec()
    }

    fn merged_tree_digest(&self, tree: &MergedTree) -> Vec<u8> {
        sha384(&canonical_test_merged_tree(tree)).to_vec()
    }
}

fn integration_blob(seed: u8, bytes: &[u8]) -> TreeEntry {
    TreeEntry::new(TreeObjectMode::Blob, vec![seed; 48], bytes.to_vec()).unwrap()
}

fn integration_snapshot(entries: Vec<(&[u8], TreeEntry)>) -> TreeSnapshot {
    TreeSnapshot::new(
        entries
            .into_iter()
            .map(|(path, entry)| (path.to_vec(), entry))
            .collect(),
    )
    .unwrap()
}

fn integration_policy() -> pqvcs_wire::policy::Policy {
    pqvcs_wire::policy::Policy {
        domain: [9; 16],
        repo: Some([8; 16]),
        epoch: 1,
        previous: vec![0; 48],
        proposer_account: [1; 16],
        proposer_key: [2; 48],
        update_threshold: 1,
        voters: Vec::new(),
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1,
        rules: vec![pqvcs_wire::policy::Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        }],
    }
}

#[allow(clippy::too_many_arguments)]
fn integration_capture_input<'a>(
    bases: &'a [BaseSnapshot],
    main: &'a TreeSnapshot,
    source: &'a TreeSnapshot,
    policy: &'a pqvcs_wire::policy::Policy,
    recomputed_bases: &'a [Vec<u8>],
    integrated_result_id: &'a [u8],
    tree_hash: &'a TestIntegrationTreeHash,
    engine_version: u32,
) -> IntegrationCaptureInput<'a> {
    IntegrationCaptureInput {
        merge: MergeInput {
            bases,
            main,
            source,
            policy,
            engine_version,
            limits: MergeLimits::interface_default(),
        },
        recomputed_bases,
        integrated_result_id,
        tree_hash,
        conflict_context: IntegrationConflictContext {
            ctx: Ctx {
                domain: [9; 16],
                journal: [10; 16],
                repo: Some([8; 16]),
                target_log: [11; 16],
                policy_epoch: policy.epoch,
            },
            main_entry: id48(0x71),
            source_entry: id48(0x72),
        },
    }
}

fn capsule_parts(
    domain: &[u8],
    repo: &[u8],
    subject: &[u8],
    result: &[u8],
    empty_section: Option<u64>,
) -> (Vec<u8>, Vec<u8>, Digest384) {
    let mut manifest = Vec::new();
    put_u64(&mut manifest, 1);
    put_b(&mut manifest, domain).unwrap();
    put_b(&mut manifest, repo).unwrap();
    put_id(&mut manifest, &typed_id(subject.to_vec())).unwrap();
    put_id(&mut manifest, &typed_id(result.to_vec())).unwrap();
    put_u64(&mut manifest, 41);
    put_u64(&mut manifest, 6);
    put_n(&mut manifest, 1).unwrap();
    put_id(&mut manifest, &typed_id(id48(0x61))).unwrap();
    put_n(&mut manifest, 1).unwrap();
    put_id(&mut manifest, &typed_id(id48(0x62))).unwrap();
    let manifest_hash = sha384(&manifest);

    let mut capsule = Vec::new();
    capsule.extend_from_slice(pqvcs_wire::capsule::TAG);
    put_u64(&mut capsule, pqvcs_wire::capsule::KIND_PROVENANCE_RECEIPT);
    put_b(&mut capsule, &manifest).unwrap();
    put_b(&mut capsule, &manifest_hash).unwrap();
    put_n(&mut capsule, pqvcs_wire::capsule::SECTION_COUNT).unwrap();
    for section in 1..=pqvcs_wire::capsule::SECTION_COUNT {
        let kind = u64::try_from(section).unwrap();
        put_u64(&mut capsule, kind);
        let mut body = Vec::new();
        if empty_section != Some(kind) {
            put_n(&mut body, 1).unwrap();
            let item = patterned(kind as u8, 24);
            put_b(&mut body, &item).unwrap();
        } else {
            put_n(&mut body, 0).unwrap();
        }
        put_b(&mut capsule, &body).unwrap();
    }
    (capsule, manifest, manifest_hash)
}

fn replace_bytes(envelope: &mut ProofEnvelope, kind: RecordKind, id: u64, value: Vec<u8>) {
    let record = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
        .unwrap();
    let field = record
        .fields
        .iter_mut()
        .find(|field| field.id == id)
        .unwrap();
    field.value = PccValue::Bytes(value);
}

fn replace_bool(envelope: &mut ProofEnvelope, kind: RecordKind, id: u64, value: bool) {
    let record = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
        .unwrap();
    let field = record
        .fields
        .iter_mut()
        .find(|field| field.id == id)
        .unwrap();
    field.value = PccValue::Bool(value);
}

fn replace_list(envelope: &mut ProofEnvelope, kind: RecordKind, id: u64, value: Vec<Vec<u8>>) {
    let record = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
        .unwrap();
    let field = record
        .fields
        .iter_mut()
        .find(|field| field.id == id)
        .unwrap();
    field.value = PccValue::BytesList(value);
}

fn record_bytes(envelope: &ProofEnvelope, kind: RecordKind, id: u64) -> Vec<u8> {
    record_field(envelope, kind)
        .unwrap()
        .bytes(id)
        .unwrap()
        .to_vec()
}

fn refresh_record_digest(
    envelope: &mut ProofEnvelope,
    kind: RecordKind,
    digest_field: u64,
    domain: DigestDomain,
) {
    let _ = domain;
    let digest = compute_evidence_digest(envelope, kind).unwrap();
    replace_bytes(envelope, kind, digest_field, digest.to_vec());
}

fn refresh_fixture_digests(envelope: &mut ProofEnvelope) {
    refresh_record_digest(
        envelope,
        RecordKind::Proposal,
        P_DIGEST,
        DigestDomain::Proposal,
    );
    refresh_record_digest(
        envelope,
        RecordKind::Policy,
        POLICY_DIGEST,
        DigestDomain::Policy,
    );

    let repository = record_bytes(envelope, RecordKind::Header, H_REPOSITORY_ID);
    let warrant_id = record_bytes(envelope, RecordKind::Warrant, W_ID);
    let proposal_digest = record_bytes(envelope, RecordKind::Proposal, P_DIGEST);
    let use_key = use_key(&repository, &warrant_id, &proposal_digest);
    replace_bytes(envelope, RecordKind::Warrant, W_USE_KEY, use_key.to_vec());
    let policy_digest = record_bytes(envelope, RecordKind::Policy, POLICY_DIGEST);
    replace_bytes(
        envelope,
        RecordKind::Warrant,
        W_POLICY_DIGEST,
        policy_digest.clone(),
    );
    replace_bytes(
        envelope,
        RecordKind::Warrant,
        W_PROPOSAL_DIGEST,
        proposal_digest,
    );

    refresh_record_digest(
        envelope,
        RecordKind::Warrant,
        W_DIGEST,
        DigestDomain::Warrant,
    );
    refresh_record_digest(
        envelope,
        RecordKind::Authorization,
        A_DIGEST,
        DigestDomain::Authorization,
    );
    refresh_record_digest(
        envelope,
        RecordKind::Integration,
        I_DIGEST,
        DigestDomain::Integration,
    );
    refresh_record_digest(
        envelope,
        RecordKind::Durability,
        D_DIGEST,
        DigestDomain::Durability,
    );
    refresh_record_digest(
        envelope,
        RecordKind::Publication,
        PUB_DIGEST,
        DigestDomain::Publication,
    );
    let capsule_bytes = record_bytes(envelope, RecordKind::Capsule, C_BYTES);
    let capsule_digest = sha384(&capsule_bytes);
    replace_bytes(
        envelope,
        RecordKind::Capsule,
        C_CAPSULE_DIGEST,
        capsule_digest.to_vec(),
    );

    let envelope_digest = if envelope.version == ProofVersion::V1 {
        let provisional = encode(envelope).unwrap();
        decode(&provisional).unwrap().transport_digest
    } else {
        projected_envelope_digest(envelope).unwrap()
    };
    let digests = [
        (6, envelope_digest.to_vec()),
        (7, record_bytes(envelope, RecordKind::Proposal, P_DIGEST)),
        (8, policy_digest),
        (9, record_bytes(envelope, RecordKind::Warrant, W_DIGEST)),
        (
            10,
            record_bytes(envelope, RecordKind::Authorization, A_DIGEST),
        ),
        (
            11,
            record_bytes(envelope, RecordKind::Integration, I_DIGEST),
        ),
        (12, record_bytes(envelope, RecordKind::Durability, D_DIGEST)),
        (
            13,
            record_bytes(envelope, RecordKind::Publication, PUB_DIGEST),
        ),
        (
            14,
            record_bytes(envelope, RecordKind::Capsule, C_CAPSULE_DIGEST),
        ),
    ];
    for (field, digest) in digests {
        replace_bytes(envelope, RecordKind::Result, field, digest);
    }
}

fn positive_envelope() -> ProofEnvelope {
    let domain = patterned(0x11, 16);
    let repository = patterned(0x12, 16);
    let journal = patterned(0x13, 16);
    let target_log = patterned(0x14, 16);
    let previous_revision = id48(0x21);
    let previous_view = id48(0x22);
    let previous_tree = id48(0x23);
    let git_head = patterned(0x24, 32);
    let mapping = id48(0x25);
    let change_id = id48(0x31);
    let integrated_tree = id48(0x32);
    let run_id = patterned(0x33, 16);
    let delegation = id48(0x34);
    let input_object = id48(0x35);
    let paths = vec![b"docs/agent-note.md".to_vec(), b"src/main.rs".to_vec()];
    let (capsule_bytes, manifest_bytes, manifest_hash) =
        capsule_parts(&domain, &repository, &change_id, &integrated_tree, None);

    let mut envelope = ProofEnvelope {
        version: ProofVersion::V1,
        transport_digest: [0; 48],
        records: vec![
            ProofRecord {
                kind: RecordKind::Header,
                fields: vec![
                    bytes(H_SCHEMA, CHANGE_PROOF_SCHEMA),
                    bytes(2, id48(0x40)),
                    bytes(H_REPOSITORY_ID, repository.clone()),
                    uint(H_FORMAT, 1),
                    bytes(H_HASH_ALGORITHM, b"sha384"),
                    bytes(H_PROFILE, STRICT_PROFILE),
                    uint(7, 150),
                    bytes(8, b"m5-test-producer"),
                ],
            },
            ProofRecord {
                kind: RecordKind::Repository,
                fields: vec![
                    bytes(1, domain.clone()),
                    bytes(R_REPOSITORY_ID, repository.clone()),
                    bytes(3, journal),
                    bytes(4, target_log),
                    bytes(R_PREVIOUS_REVISION, previous_revision.clone()),
                    bytes(6, previous_view),
                    bytes(R_PREVIOUS_TREE, previous_tree.clone()),
                    uint(8, 184),
                    boolean(R_GIT_PRESENT, true),
                    bytes(10, b"sha256"),
                    bytes(11, b"refs/heads/main"),
                    bytes(12, git_head.clone()),
                    bytes(R_GIT_MAPPING, mapping.clone()),
                    bytes(R_GIT_ORDINAL_REVISION, previous_revision.clone()),
                    bytes(15, b"lossless"),
                ],
            },
            ProofRecord {
                kind: RecordKind::Proposal,
                fields: vec![
                    bytes(P_CHANGE_ID, change_id.clone()),
                    list(2, vec![id48(0x41)]),
                    list(P_PATHS, paths.clone()),
                    list(P_INPUT_OBJECTS, vec![input_object.clone()]),
                    list(P_OUTPUT_OBJECTS, vec![integrated_tree.clone()]),
                    bytes(6, id48(0x42)),
                    bytes(P_AGENT_RUN_ID, run_id.clone()),
                    bytes(P_DELEGATION_ID, delegation.clone()),
                    bytes(P_DIGEST, vec![0; 48]),
                ],
            },
            ProofRecord {
                kind: RecordKind::Policy,
                fields: vec![
                    bytes(1, id48(0x43)),
                    uint(POLICY_EPOCH, 7),
                    uint(3, 2),
                    bytes(POLICY_BYTES, b"policy:land-agent"),
                    bytes(5, Vec::new()),
                    list(6, vec![b"rule:allow".to_vec()]),
                    bytes(POLICY_DIGEST, vec![0; 48]),
                ],
            },
            ProofRecord {
                kind: RecordKind::Warrant,
                fields: vec![
                    boolean(W_PRESENT, true),
                    bytes(W_SCHEMA, AGENT_CHANGE_WARRANT_SCHEMA),
                    bytes(W_ID, id48(0x44)),
                    bytes(4, patterned(0x45, 24)),
                    bytes(W_REPOSITORY_ID, repository.clone()),
                    bytes(6, b"refs/heads/main"),
                    bytes(W_RUN_ID, run_id.clone()),
                    bytes(W_DELEGATION_ID, delegation.clone()),
                    bytes(9, id48(0x46)),
                    bytes(10, id48(0x47)),
                    bytes(W_ACTION, b"Land"),
                    uint(12, 1),
                    list(W_PATHS, paths.clone()),
                    bytes(W_PREVIOUS_REVISION, previous_revision.clone()),
                    bytes(W_PREVIOUS_TREE, previous_tree.clone()),
                    bytes(W_PROPOSAL_DIGEST, vec![0; 48]),
                    bytes(W_POLICY_DIGEST, vec![0; 48]),
                    uint(W_POLICY_EPOCH, 7),
                    uint(W_NOT_BEFORE, 100),
                    uint(W_EXPIRY, 200),
                    uint(21, 300),
                    bytes(W_USE_KEY, vec![0; 48]),
                    bytes(23, patterned(0x48, 96)),
                    bytes(24, patterned(0x49, 96)),
                    bytes(W_DIGEST, vec![0; 48]),
                ],
            },
            ProofRecord {
                kind: RecordKind::Authorization,
                fields: vec![
                    bytes(1, patterned(0x4a, 96)),
                    bytes(A_ACTION_TYPE, b"Land"),
                    uint(3, 1),
                    bytes(4, id48(0x46)),
                    bytes(A_AGENT_RUN_ID, run_id),
                    bytes(A_DELEGATION_ID, delegation.clone()),
                    list(7, paths.clone()),
                    list(8, vec![input_object.clone()]),
                    list(9, vec![integrated_tree.clone()]),
                    bytes(10, id48(0x46)),
                    bytes(11, b"ML-DSA-87"),
                    bytes(12, patterned(0x4c, 96)),
                    bytes(A_DELEGATION_BYTES, patterned(0x4d, 80)),
                    bytes(A_DECISION, b"allow"),
                    list(15, Vec::new()),
                    bytes(A_DIGEST, vec![0; 48]),
                ],
            },
            ProofRecord {
                kind: RecordKind::Integration,
                fields: vec![
                    bytes(1, MERGE_ENGINE_ID),
                    uint(2, 1),
                    list(3, vec![id48(0x4e)]),
                    bytes(I_BASE_TREE, previous_tree.clone()),
                    bytes(5, previous_tree),
                    bytes(6, id48(0x50)),
                    list(7, Vec::new()),
                    bytes(I_INTEGRATED_TREE, integrated_tree.clone()),
                    bytes(I_INTEGRATED_RESULT_ID, change_id.clone()),
                    bytes(I_DIGEST, vec![0; 48]),
                ],
            },
            ProofRecord {
                kind: RecordKind::Durability,
                fields: vec![
                    bytes(D_OPERATION_ID, id48(0x51)),
                    uint(2, 184),
                    list(3, vec![integrated_tree.clone()]),
                    bytes(D_APPEND_OPERATION_ID, id48(0x51)),
                    uint(5, 184),
                    bytes(6, id48(0x52)),
                    bytes(7, b"durable"),
                    bytes(8, id48(0x53)),
                    uint(9, 7),
                    uint(10, 7),
                    boolean(11, true),
                    boolean(12, true),
                    boolean(13, true),
                    bytes(14, id48(0x54)),
                    bytes(15, id48(0x54)),
                    bytes(D_DIGEST, vec![0; 48]),
                ],
            },
            ProofRecord {
                kind: RecordKind::Publication,
                fields: vec![
                    bytes(1, b"git-colocation"),
                    bytes(2, b"refs/heads/main"),
                    bytes(3, git_head),
                    bytes(4, patterned(0x55, 32)),
                    bytes(5, patterned(0x56, 32)),
                    bytes(PUB_ORDINAL_HEAD, change_id),
                    bytes(PUB_MAPPING_RECORD, mapping),
                    bytes(8, patterned(0x57, 64)),
                    boolean(9, true),
                    bytes(10, b"published"),
                    boolean(11, false),
                    boolean(12, false),
                    list(13, vec![patterned(0x58, 32)]),
                    bytes(PUB_DIGEST, vec![0; 48]),
                    bytes(15, Vec::new()),
                ],
            },
            ProofRecord {
                kind: RecordKind::Capsule,
                fields: vec![
                    uint(C_KIND, pqvcs_wire::capsule::KIND_PROVENANCE_RECEIPT),
                    bytes(2, manifest_bytes),
                    bytes(3, manifest_hash.to_vec()),
                    bytes(C_BYTES, capsule_bytes),
                    bytes(C_CAPSULE_DIGEST, vec![0; 48]),
                    bytes(C_REQUESTED_PROFILE, STRICT_PROFILE),
                ],
            },
            ProofRecord {
                kind: RecordKind::Result,
                fields: vec![
                    boolean(1, true),
                    bytes(2, b"OK"),
                    bytes(3, Vec::new()),
                    list(4, Vec::new()),
                    bytes(5, b"orthogonal-status-projection"),
                    bytes(6, vec![0; 48]),
                    bytes(7, vec![0; 48]),
                    bytes(8, vec![0; 48]),
                    bytes(9, vec![0; 48]),
                    bytes(10, vec![0; 48]),
                    bytes(11, vec![0; 48]),
                    bytes(12, vec![0; 48]),
                    bytes(13, vec![0; 48]),
                    bytes(14, vec![0; 48]),
                ],
            },
        ],
    };
    refresh_fixture_digests(&mut envelope);
    envelope
}

pub(crate) fn positive_bytes() -> Vec<u8> {
    encode(&positive_envelope()).unwrap()
}

pub(crate) fn positive_durable_acceptance(
) -> pqvcs_server_proofs::durable_acceptance::CapturedDurableAcceptance {
    let envelope = positive_envelope();
    let record = envelope.record(RecordKind::Durability).unwrap().clone();
    let facts = PccDurabilityFacts {
        outcome: PccDurabilityOutcome::Durable,
        operation_id: record.bytes(1).unwrap().to_vec(),
        operation_position: record.uint(2).unwrap(),
        object_ids: record.bytes_list(3).unwrap().to_vec(),
        append_operation_id: record.bytes(4).unwrap().to_vec(),
        append_journal_sequence: record.uint(5).unwrap(),
        append_reread: record.bytes(6).unwrap().to_vec(),
        append_status: record.bytes(7).unwrap().to_vec(),
        generation_writer: record.bytes(8).unwrap().to_vec(),
        generation: record.uint(9).unwrap(),
        fence: record.uint(10).unwrap(),
        compared: record.bool(11).unwrap(),
        data_sync: record.bool(12).unwrap(),
        directory_sync: record.bool(13).unwrap(),
        staged_reread: record.bytes(14).unwrap().to_vec(),
        published_reread: record.bytes(15).unwrap().to_vec(),
    };
    pqvcs_server_proofs::durable_acceptance::CapturedDurableAcceptance { record, facts }
}

fn encode_unvalidated(records: &[ProofRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(CHANGE_PROOF_TAG);
    put_n(&mut out, records.len()).unwrap();
    let mut digest = [0; 48];
    for record in records {
        let body = encode_record_body(record).unwrap();
        put_b(&mut out, &body).unwrap();
        if record.kind == RecordKind::Capsule {
            digest = sha384(&out);
        }
    }
    put_b(&mut out, &digest).unwrap();
    out
}

fn mutated_bytes(kind: RecordKind, id: u64, value: Vec<u8>) -> Vec<u8> {
    let mut envelope = positive_envelope();
    replace_bytes(&mut envelope, kind, id, value);
    encode(&envelope).unwrap()
}

fn refusal(bytes: &[u8]) -> PccRefusal {
    match evaluate(bytes) {
        ProofVerdict::Refused(error) => error,
        other => panic!("expected refusal, got {other:?}"),
    }
}

#[derive(Debug)]
struct PositiveM4Section {
    section: pqvcs_server_proofs::proof_composition::ProofSection,
}

impl ValidatedProofSection for PositiveM4Section {
    fn section(&self) -> pqvcs_server_proofs::proof_composition::ProofSection {
        self.section
    }

    fn subject_occurrence_present(&self, _pin: &ProofSubjectPin) -> bool {
        self.section == pqvcs_server_proofs::proof_composition::ProofSection::History
    }

    fn journal_coverage(&self) -> Option<(u64, u64)> {
        (self.section == pqvcs_server_proofs::proof_composition::ProofSection::History)
            .then_some((1, 100))
    }

    fn witness_quorum(&self) -> Option<WitnessQuorumStatus> {
        (self.section == pqvcs_server_proofs::proof_composition::ProofSection::NoteTime)
            .then_some(WitnessQuorumStatus::NotRequired)
    }

    fn freshness(&self) -> Option<FreshnessStatus> {
        (self.section == pqvcs_server_proofs::proof_composition::ProofSection::NoteTime)
            .then_some(FreshnessStatus::Fresh)
    }

    fn time_tier(&self) -> Option<TimeTier> {
        (self.section == pqvcs_server_proofs::proof_composition::ProofSection::NoteTime)
            .then_some(TimeTier::OperatorBoundedTime)
    }

    fn strict_witness(&self) -> Option<StrictWitnessStatus> {
        (self.section == pqvcs_server_proofs::proof_composition::ProofSection::StrictHeads)
            .then_some(StrictWitnessStatus::NotRequired)
    }
}

fn positive_typed_policy(envelope: &ProofEnvelope) -> pqvcs_wire::policy::Policy {
    pqvcs_wire::policy::Policy {
        domain: fixed16(&record_bytes(envelope, RecordKind::Repository, 1)),
        repo: Some(fixed16(&record_bytes(
            envelope,
            RecordKind::Repository,
            R_REPOSITORY_ID,
        ))),
        epoch: 7,
        previous: Vec::new(),
        proposer_account: fixed16(&patterned(0x81, 16)),
        proposer_key: id48(0x82).try_into().unwrap(),
        update_threshold: 1,
        voters: Vec::new(),
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1,
        rules: Vec::new(),
    }
}

fn positive_typed_envelope() -> (ProofEnvelope, pqvcs_wire::policy::Policy) {
    let mut envelope = positive_envelope();
    let policy = positive_typed_policy(&envelope);
    replace_bytes(
        &mut envelope,
        RecordKind::Policy,
        POLICY_BYTES,
        policy.encode().unwrap(),
    );
    refresh_fixture_digests(&mut envelope);
    let encoded = encode(&envelope).unwrap();
    (decode(&encoded).unwrap(), policy)
}

fn positive_m4_sections() -> Vec<PositiveM4Section> {
    [
        pqvcs_server_proofs::proof_composition::ProofSection::SubjectReplay,
        pqvcs_server_proofs::proof_composition::ProofSection::NativeRolePaths,
        pqvcs_server_proofs::proof_composition::ProofSection::History,
        pqvcs_server_proofs::proof_composition::ProofSection::ColdTrust,
        pqvcs_server_proofs::proof_composition::ProofSection::NoteTime,
        pqvcs_server_proofs::proof_composition::ProofSection::PublicationRoles,
        pqvcs_server_proofs::proof_composition::ProofSection::StrictHeads,
        pqvcs_server_proofs::proof_composition::ProofSection::ObjectClosure,
    ]
    .into_iter()
    .map(|section| PositiveM4Section { section })
    .collect()
}

fn available_fixture_objects(envelope: &ProofEnvelope) -> BTreeSet<Vec<u8>> {
    let mut available = BTreeSet::new();
    for field in [P_INPUT_OBJECTS, P_OUTPUT_OBJECTS] {
        if let Some(objects) = record_field(envelope, RecordKind::Proposal)
            .ok()
            .and_then(|record| record.bytes_list(field))
        {
            available.extend(objects.iter().cloned());
        }
    }
    available
}

fn positive_evaluation<'a>(
    envelope: &'a ProofEnvelope,
    policy: &'a pqvcs_wire::policy::Policy,
    policy_decision: &'a PolicyDecision,
    sections: &'a [&'a dyn ValidatedProofSection],
    available: &'a BTreeSet<Vec<u8>>,
    warrant: &'a PccWarrantDecision,
    integration_outcome: &'a MergeOutcome,
) -> PccEvaluationInput<'a> {
    let maximal_bases = record_field(envelope, RecordKind::Integration)
        .unwrap()
        .bytes_list(3)
        .unwrap()
        .to_vec();
    let object_ids = record_field(envelope, RecordKind::Durability)
        .unwrap()
        .bytes_list(3)
        .unwrap()
        .to_vec();
    let witness_results = record_field(envelope, RecordKind::Publication)
        .unwrap()
        .bytes_list(13)
        .unwrap()
        .to_vec();
    let integration = PccIntegrationEvaluation {
        engine_id: record_bytes(envelope, RecordKind::Integration, 1),
        engine_version: 1,
        maximal_bases,
        base_tree: record_bytes(envelope, RecordKind::Integration, I_BASE_TREE),
        main_tree: record_bytes(envelope, RecordKind::Integration, 5),
        source_tree: record_bytes(envelope, RecordKind::Integration, 6),
        conflict_set: record_field(envelope, RecordKind::Integration)
            .unwrap()
            .bytes_list(7)
            .unwrap()
            .to_vec(),
        integrated_tree: record_bytes(envelope, RecordKind::Integration, I_INTEGRATED_TREE),
        integrated_result_id: record_bytes(
            envelope,
            RecordKind::Integration,
            I_INTEGRATED_RESULT_ID,
        ),
        outcome: integration_outcome,
    };
    PccEvaluationInput {
        envelope,
        evaluation_time: Some(150),
        available_objects: available,
        proof_sections: sections,
        composition_requirements: ProofCompositionRequirements::structural(),
        composition_observations: ProofCompositionObservations::default(),
        build_evidence: None,
        policy: Some(PccPolicyEvaluation {
            policy,
            decision: policy_decision,
            warrant_required: true,
        }),
        authorization: Some(PccAuthorizationFacts {
            action_signature_valid: true,
            delegation_valid: Some(true),
            decision_allow: true,
        }),
        integration: Some(integration),
        warrant: Some(warrant),
        durability: Some(PccDurabilityFacts {
            operation_id: record_bytes(envelope, RecordKind::Durability, D_OPERATION_ID),
            operation_position: 184,
            object_ids,
            append_operation_id: record_bytes(
                envelope,
                RecordKind::Durability,
                D_APPEND_OPERATION_ID,
            ),
            append_journal_sequence: 184,
            append_reread: record_bytes(envelope, RecordKind::Durability, 6),
            append_status: record_bytes(envelope, RecordKind::Durability, 7),
            generation_writer: record_bytes(envelope, RecordKind::Durability, 8),
            generation: 7,
            fence: 7,
            compared: true,
            data_sync: true,
            directory_sync: true,
            staged_reread: record_bytes(envelope, RecordKind::Durability, 14),
            published_reread: record_bytes(envelope, RecordKind::Durability, 15),
            outcome: PccDurabilityOutcome::Durable,
        }),
        publication: Some(PccPublicationFacts {
            kind: record_bytes(envelope, RecordKind::Publication, 1),
            target_ref: record_bytes(envelope, RecordKind::Publication, 2),
            before_git_head: record_bytes(envelope, RecordKind::Publication, 3),
            after_git_commit: record_bytes(envelope, RecordKind::Publication, 4),
            git_tree: record_bytes(envelope, RecordKind::Publication, 5),
            ordinal_head: record_bytes(envelope, RecordKind::Publication, PUB_ORDINAL_HEAD),
            mapping_record: record_bytes(envelope, RecordKind::Publication, PUB_MAPPING_RECORD),
            publication_receipt: record_bytes(envelope, RecordKind::Publication, 8),
            publication_reread: true,
            publication_status: record_bytes(envelope, RecordKind::Publication, 10),
            witness_required: false,
            strict_witness_required: false,
            witness_results,
            witness_intake_reconciliation_evidence: record_bytes(
                envelope,
                RecordKind::Publication,
                15,
            ),
            witness_intake_reconciliation: None,
            outcome: PccPublicationOutcome::Published,
        }),
    }
}

fn handoff_producer_build_id() -> String {
    format!("m5-handoff-evidence/sha256/{}", "c".repeat(64))
}

mod part_1;
mod part_2;
