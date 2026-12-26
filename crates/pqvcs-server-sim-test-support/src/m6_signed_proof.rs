#![allow(dead_code)]

use std::fs;
use std::path::Path;
use std::sync::{Arc, LazyLock};

use crate::test_keys::{
    load_key_pair, TEST_ONLY_STRICT_M6_AGENT_KEY, TEST_ONLY_STRICT_M6_DEVICE_KEY,
};

use pqvcs_kernel_primitives::crypto::{
    verify_signature, KeyPair, Profile, PublicKey, SigAlgorithm, Signature,
};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel_primitives::record::action::{ActionRecord, ActionScope, ActionType};
use pqvcs_kernel_primitives::record::agent_change_warrant::{
    compute_use_key, sign_warrant, AgentChangeWarrant,
};
use pqvcs_kernel_primitives::record::delegation::{DelegationRecord, DelegationScope};
use pqvcs_kernel_primitives::record::{PublicKeyFile, SignedRecord, StoredRecord};
use pqvcs_server_hosted::hosted_archive::{ArchiveObjectInput, ArchiveObjectKind};
use pqvcs_server_proofs::change_proof::{
    authorization_digest, decode, durability_digest, encode, evaluate_verified, integration_digest,
    object_closure_roots, proposal_digest, sha384, warrant_digest, PccValue, ProofEnvelope,
    ProofRecord, ProofSignatureVerifier, ProofTrustAnchors, ProofVerdict, RecordKind,
    SignatureVerificationRefusal, TrustedProofKey,
};
use pqvcs_wire::capsule;
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedRepositoryIdentity, HostedScope};

pub const POSITIVE_PROOF: &[u8] =
    include_bytes!("../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

pub struct SignedM6Proof {
    pub proof_bytes: Vec<u8>,
    pub trust_anchors: ProofTrustAnchors,
    pub scope: HostedScope,
    pub closure_objects: Vec<ArchiveObjectInput>,
    pub not_before: u64,
    pub expiry: u64,
}

#[derive(Debug)]
struct KernelProofSignatureVerifier;

impl ProofSignatureVerifier for KernelProofSignatureVerifier {
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key_bytes: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        let alg = SigAlgorithm::from_id(algorithm)
            .ok_or(SignatureVerificationRefusal::UnsupportedAlgorithm)?;
        let pk = PublicKey::from_encoded(alg, public_key_bytes)
            .map_err(|_| SignatureVerificationRefusal::Malformed)?;
        let sig = Signature::new(alg, signature.to_vec());
        verify_signature(&pk, payload, &sig).map_err(|_| SignatureVerificationRefusal::Invalid)
    }
}

fn set_field(rec: &mut ProofRecord, id: u64, value: PccValue) {
    if let Some(field) = rec.fields.iter_mut().find(|f| f.id == id) {
        field.value = value;
    } else {
        panic!("missing field {id} in {:?}", rec.kind);
    }
}

fn rec_mut(env: &mut ProofEnvelope, kind: RecordKind) -> &mut ProofRecord {
    env.records
        .iter_mut()
        .find(|r| r.kind == kind)
        .expect("record present")
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_n(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
}

fn put_b(out: &mut Vec<u8>, bytes: &[u8]) {
    put_n(out, bytes.len());
    out.extend_from_slice(bytes);
}

fn put_id(out: &mut Vec<u8>, digest: &[u8; 48]) {
    put_b(out, b"sha384");
    put_b(out, digest);
}

fn build_capsule(
    domain: &[u8],
    repo: &[u8],
    subject: &[u8; 48],
    result: &[u8; 48],
    capsule_obj: &[u8; 48],
) -> (Vec<u8>, Vec<u8>, [u8; 48]) {
    let mut manifest = Vec::new();
    put_u64(&mut manifest, 1);
    put_b(&mut manifest, domain);
    put_b(&mut manifest, repo);
    put_id(&mut manifest, subject);
    put_id(&mut manifest, result);
    put_u64(&mut manifest, 41);
    put_u64(&mut manifest, 6);
    put_n(&mut manifest, 1);
    put_id(&mut manifest, capsule_obj);
    put_n(&mut manifest, 1);
    put_id(&mut manifest, &[0x62; 48]);
    let manifest_hash = sha384(&manifest);

    let mut cap = Vec::new();
    cap.extend_from_slice(capsule::TAG);
    put_u64(&mut cap, capsule::KIND_PROVENANCE_RECEIPT);
    put_b(&mut cap, &manifest);
    put_b(&mut cap, &manifest_hash);
    put_n(&mut cap, capsule::SECTION_COUNT);
    for section in 1..=capsule::SECTION_COUNT {
        let kind = u64::try_from(section).unwrap();
        put_u64(&mut cap, kind);
        let mut body = Vec::new();
        put_n(&mut body, 1);
        let item = vec![kind as u8; 24];
        put_b(&mut body, &item);
        put_b(&mut cap, &body);
    }
    (cap, manifest, manifest_hash)
}

fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

pub fn scope_from_proof(team_id: [u8; 16], proof_bytes: &[u8]) -> HostedScope {
    let envelope = decode(proof_bytes).expect("proof decodes");
    let header = envelope.record(RecordKind::Header).expect("header");
    let repository = envelope.record(RecordKind::Repository).expect("repository");
    let publication = envelope
        .record(RecordKind::Publication)
        .expect("publication");
    HostedScope::new(
        team_id,
        HostedRepositoryIdentity::new(
            repository
                .bytes(2)
                .expect("repository id")
                .try_into()
                .expect("repository id width"),
            header.uint(4).expect("format"),
            header.bytes(5).expect("hash algorithm").to_vec(),
            header.bytes(6).expect("signature profile").to_vec(),
        )
        .expect("repository identity"),
        repository
            .bytes(3)
            .expect("journal")
            .try_into()
            .expect("journal width"),
        repository
            .bytes(4)
            .expect("target")
            .try_into()
            .expect("target width"),
        publication.bytes(2).expect("publication target").to_vec(),
    )
    .expect("hosted scope")
}

/// Builds a cryptographically valid ML-DSA-87 signed agent proof bound to `scope`
/// and validity window `[not_before, expiry]`, together with matching closure objects
/// and enrolled trust anchors. Results are cached across test processes under
/// `m6_cache_dir()`.
pub fn signed_agent_proof_for_scope(
    scope: &HostedScope,
    not_before: u64,
    expiry: u64,
) -> SignedM6Proof {
    let cache_key = crate::m6_signed_proof_cache::signed_proof_cache_key(scope, not_before, expiry);
    crate::m6_signed_proof_cache::load_or_build_signed_proof_in(
        &crate::m6_signed_proof_cache::m6_cache_dir(),
        &cache_key,
        scope,
        not_before,
        expiry,
        || build_signed_agent_proof_for_scope(scope, not_before, expiry),
    )
}

pub fn build_signed_agent_proof_for_scope(
    scope: &HostedScope,
    not_before: u64,
    expiry: u64,
) -> (SignedM6Proof, crate::m6_signed_proof_cache::SignerKeyPairs) {
    static DEVICE_KP: LazyLock<KeyPair> =
        LazyLock::new(|| load_key_pair(TEST_ONLY_STRICT_M6_DEVICE_KEY));
    static AGENT_KP: LazyLock<KeyPair> =
        LazyLock::new(|| load_key_pair(TEST_ONLY_STRICT_M6_AGENT_KEY));
    let device_kp = &*DEVICE_KP;
    let agent_kp = &*AGENT_KP;
    let device_pk = device_kp.public();
    let agent_pk = agent_kp.public();

    let mut env = decode(POSITIVE_PROOF).expect("positive fixture decodes");

    // Bind Header and Repository identity to `scope`.
    let repository = scope.repository.repository_id.to_vec();
    {
        let header = rec_mut(&mut env, RecordKind::Header);
        set_field(header, 3, PccValue::Bytes(repository.clone()));
    }
    let (domain, previous_revision, previous_tree) = {
        let repo_rec = rec_mut(&mut env, RecordKind::Repository);
        set_field(repo_rec, 2, PccValue::Bytes(repository.clone()));
        set_field(
            repo_rec,
            3,
            PccValue::Bytes(scope.authority_journal_id.to_vec()),
        );
        set_field(repo_rec, 4, PccValue::Bytes(scope.target_log_id.to_vec()));
        (
            repo_rec.bytes(1).unwrap().to_vec(),
            repo_rec.bytes(5).unwrap().to_vec(),
            repo_rec.bytes(7).unwrap().to_vec(),
        )
    };

    // Real closure objects whose SHA-384 digests populate Proposal, Integration, and Capsule.
    let input_bytes = b"m6-signed-fixture-input-object".to_vec();
    let output_bytes = b"m6-signed-fixture-output-tree".to_vec();
    let capsule_obj_bytes = b"m6-signed-fixture-capsule-object".to_vec();
    let input_id = sha384(&input_bytes);
    let output_id = sha384(&output_bytes);
    let capsule_obj_id = sha384(&capsule_obj_bytes);

    let (change_id, run_id, paths) = {
        let prop = env.record(RecordKind::Proposal).unwrap();
        let change_id: [u8; 48] = prop.bytes(1).unwrap().try_into().unwrap();
        (
            change_id,
            prop.bytes(7).unwrap().to_vec(),
            prop.bytes_list(3).unwrap().to_vec(),
        )
    };
    let (policy_digest, policy_epoch) = {
        let pol = env.record(RecordKind::Policy).unwrap();
        (pol.bytes(7).unwrap().to_vec(), pol.uint(2).unwrap())
    };
    let (warrant_id, nonce, branch_or_target) = {
        let war = env.record(RecordKind::Warrant).unwrap();
        (
            war.bytes(3).unwrap().to_vec(),
            war.bytes(4).unwrap().to_vec(),
            war.bytes(6).unwrap().to_vec(),
        )
    };

    let delegation_record = DelegationRecord {
        delegator: device_kp.key_id(),
        agent_public_key: agent_pk.clone(),
        workload: b"m6-fixture-workload".to_vec(),
        agent_run: run_id.clone(),
        scopes: vec![DelegationScope {
            repository: repository.clone(),
            patterns: paths.clone(),
            actions: vec![ActionType::Land],
        }],
        not_before,
        expiry,
    };
    let signed_delegation = SignedRecord::sign(&delegation_record, device_kp, Profile::Strict)
        .expect("sign delegation");
    let delegation_id = signed_delegation.entry_id(HashAlgorithm::Sha384);
    let delegation_bytes = StoredRecord::from_signed(&signed_delegation)
        .encode()
        .expect("encode stored delegation");

    // Update Proposal with real input/output object IDs and delegation ID.
    let proposal_digest_bytes = {
        let prop = rec_mut(&mut env, RecordKind::Proposal);
        set_field(prop, 4, PccValue::BytesList(vec![input_id.to_vec()]));
        set_field(prop, 5, PccValue::BytesList(vec![output_id.to_vec()]));
        set_field(prop, 8, PccValue::Bytes(delegation_id.clone()));
        let d = proposal_digest(prop).unwrap().to_vec();
        set_field(prop, 9, PccValue::Bytes(d.clone()));
        d
    };

    // Update Integration with output_id as integratedTree (8).
    {
        let integration = rec_mut(&mut env, RecordKind::Integration);
        set_field(integration, 8, PccValue::Bytes(output_id.to_vec()));
        let d = integration_digest(integration).unwrap().to_vec();
        set_field(integration, 10, PccValue::Bytes(d));
    }

    // Rebuild Capsule with scope repository ID, output_id, and capsule_obj_id.
    let (capsule_bytes, manifest_bytes, manifest_hash) = build_capsule(
        &domain,
        &repository,
        &change_id,
        &output_id,
        &capsule_obj_id,
    );
    let capsule_digest = sha384(&capsule_bytes);
    {
        let cap = rec_mut(&mut env, RecordKind::Capsule);
        set_field(cap, 2, PccValue::Bytes(manifest_bytes));
        set_field(cap, 3, PccValue::Bytes(manifest_hash.to_vec()));
        set_field(cap, 4, PccValue::Bytes(capsule_bytes));
        set_field(cap, 5, PccValue::Bytes(capsule_digest.to_vec()));
    }

    // Sign Warrant.
    let proposal_oid =
        ObjectId::from_digest(HashAlgorithm::Sha384, &proposal_digest_bytes).unwrap();
    let use_key = compute_use_key(
        HashAlgorithm::Sha384,
        &repository,
        &warrant_id,
        &proposal_oid,
    )
    .unwrap();
    let max_window = expiry.saturating_sub(not_before).saturating_add(1_000);
    let warrant_record = AgentChangeWarrant {
        warrant_id: warrant_id.clone(),
        nonce,
        repository: repository.clone(),
        branch_or_target,
        run: run_id.clone(),
        delegation: delegation_id.clone(),
        agent_key: agent_kp.key_id(),
        delegator_key: device_kp.key_id(),
        action: ActionType::Land,
        paths: paths.clone(),
        previous_revision: ObjectId::from_digest(HashAlgorithm::Sha384, &previous_revision)
            .unwrap(),
        previous_tree: ObjectId::from_digest(HashAlgorithm::Sha384, &previous_tree).unwrap(),
        proposal: proposal_oid,
        policy_digest: ObjectId::from_digest(HashAlgorithm::Sha384, &policy_digest).unwrap(),
        policy_epoch,
        not_before,
        expiry,
        maximum_one_use_window: max_window,
        use_key: use_key.clone(),
    };
    let signed_warrant =
        sign_warrant(&warrant_record, device_kp, Profile::Strict).expect("sign warrant");

    {
        let war = rec_mut(&mut env, RecordKind::Warrant);
        set_field(war, 5, PccValue::Bytes(repository.clone()));
        set_field(war, 8, PccValue::Bytes(delegation_id.clone()));
        set_field(
            war,
            9,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(
            war,
            10,
            PccValue::Bytes(device_kp.key_id().as_bytes().to_vec()),
        );
        set_field(war, 16, PccValue::Bytes(proposal_digest_bytes.clone()));
        set_field(war, 19, PccValue::Uint(not_before));
        set_field(war, 20, PccValue::Uint(expiry));
        set_field(war, 21, PccValue::Uint(max_window));
        set_field(war, 22, PccValue::Bytes(use_key.digest().to_vec()));
        set_field(war, 23, PccValue::Bytes(signed_warrant.payload.clone()));
        set_field(
            war,
            24,
            PccValue::Bytes(signed_warrant.signature.bytes().to_vec()),
        );
        let d = warrant_digest(war).unwrap().to_vec();
        set_field(war, 25, PccValue::Bytes(d));
    }

    // Sign ActionRecord.
    let action_record = ActionRecord {
        action_type: ActionType::Land,
        actor: agent_kp.key_id(),
        device: b"m6-fixture-workload".to_vec(),
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run_id.clone()),
        scope: ActionScope { repository, paths },
        base: None,
        inputs: vec![ObjectId::from_digest(HashAlgorithm::Sha384, &input_id).unwrap()],
        outputs: vec![ObjectId::from_digest(HashAlgorithm::Sha384, &output_id).unwrap()],
        intent: None,
        client_time: not_before,
    };
    let signed_action =
        SignedRecord::sign(&action_record, agent_kp, Profile::Strict).expect("sign action");

    {
        let auth = rec_mut(&mut env, RecordKind::Authorization);
        set_field(auth, 1, PccValue::Bytes(signed_action.payload.clone()));
        set_field(
            auth,
            4,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(auth, 5, PccValue::Bytes(run_id));
        set_field(auth, 6, PccValue::Bytes(delegation_id));
        set_field(auth, 8, PccValue::BytesList(vec![input_id.to_vec()]));
        set_field(auth, 9, PccValue::BytesList(vec![output_id.to_vec()]));
        set_field(
            auth,
            10,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(auth, 11, PccValue::Bytes(b"ML-DSA-87".to_vec()));
        set_field(
            auth,
            12,
            PccValue::Bytes(signed_action.signature.bytes().to_vec()),
        );
        set_field(auth, 13, PccValue::Bytes(delegation_bytes));
        let d = authorization_digest(auth).unwrap().to_vec();
        set_field(auth, 16, PccValue::Bytes(d));
    }

    // Update Durability objectIds and use_key and recompute digest.
    {
        let dur = rec_mut(&mut env, RecordKind::Durability);
        set_field(dur, 3, PccValue::BytesList(vec![output_id.to_vec()]));
        set_field(dur, 14, PccValue::Bytes(use_key.digest().to_vec()));
        let d = durability_digest(dur).unwrap().to_vec();
        set_field(dur, 16, PccValue::Bytes(d));
    }

    // Refresh Result record digests so offline bundle readers stay consistent.
    let provisional = encode(&env).expect("encode provisional");
    let env_digest = decode(&provisional).unwrap().transport_digest;
    let result_updates = [
        (6, env_digest.to_vec()),
        (
            7,
            env.record(RecordKind::Proposal)
                .unwrap()
                .bytes(9)
                .unwrap()
                .to_vec(),
        ),
        (
            8,
            env.record(RecordKind::Policy)
                .unwrap()
                .bytes(7)
                .unwrap()
                .to_vec(),
        ),
        (
            9,
            env.record(RecordKind::Warrant)
                .unwrap()
                .bytes(25)
                .unwrap()
                .to_vec(),
        ),
        (
            10,
            env.record(RecordKind::Authorization)
                .unwrap()
                .bytes(16)
                .unwrap()
                .to_vec(),
        ),
        (
            11,
            env.record(RecordKind::Integration)
                .unwrap()
                .bytes(10)
                .unwrap()
                .to_vec(),
        ),
        (
            12,
            env.record(RecordKind::Durability)
                .unwrap()
                .bytes(16)
                .unwrap()
                .to_vec(),
        ),
        (
            13,
            env.record(RecordKind::Publication)
                .unwrap()
                .bytes(14)
                .unwrap()
                .to_vec(),
        ),
        (
            14,
            env.record(RecordKind::Capsule)
                .unwrap()
                .bytes(5)
                .unwrap()
                .to_vec(),
        ),
    ];
    {
        let res = rec_mut(&mut env, RecordKind::Result);
        for (id, val) in result_updates {
            set_field(res, id, PccValue::Bytes(val));
        }
    }

    let proof_bytes = encode(&env).expect("encode signed proof");
    let trust_anchors = ProofTrustAnchors::new(vec![TrustedProofKey::new(
        device_pk.alg().id().to_vec(),
        device_pk.encode(),
    )
    .expect("trusted proof key")])
    .expect("trust anchors");

    // Sanity check: must pass full cryptographic verification at `not_before`.
    let verdict = evaluate_verified(&proof_bytes, not_before, &trust_anchors);
    assert!(
        matches!(verdict, ProofVerdict::Accepted(_)),
        "signed fixture must pass evaluate_verified: {verdict:?}"
    );

    let mut closure_objects = vec![
        ArchiveObjectInput {
            name: format!("objects/{}", hex_bytes(&input_id)),
            kind: ArchiveObjectKind::Dependency,
            class: EvidenceClass::DependencyObjects,
            object_id: input_id,
            bytes: input_bytes,
            in_declared_closure: true,
        },
        ArchiveObjectInput {
            name: format!("objects/{}", hex_bytes(&output_id)),
            kind: ArchiveObjectKind::Dependency,
            class: EvidenceClass::DependencyObjects,
            object_id: output_id,
            bytes: output_bytes,
            in_declared_closure: true,
        },
        ArchiveObjectInput {
            name: format!("objects/{}", hex_bytes(&capsule_obj_id)),
            kind: ArchiveObjectKind::Dependency,
            class: EvidenceClass::DependencyObjects,
            object_id: capsule_obj_id,
            bytes: capsule_obj_bytes,
            in_declared_closure: true,
        },
    ];
    closure_objects.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        object_closure_roots(&decode(&proof_bytes).unwrap()).len(),
        closure_objects.len(),
        "closure objects must exactly match object_closure_roots"
    );

    let signer_keys = vec![(device_pk.alg().id().to_vec(), device_pk.encode())];
    (
        SignedM6Proof {
            proof_bytes,
            trust_anchors,
            scope: scope.clone(),
            closure_objects,
            not_before,
            expiry,
        },
        signer_keys,
    )
}

/// Produces a forged proof by zeroing warrant/action/delegation signature fields,
/// setting an expired warrant window `[100, 200]`, and recomputing SHA-384 digests.
pub fn forge_zeroed_expired_proof(base_proof: &[u8]) -> Vec<u8> {
    let mut env = decode(base_proof).expect("base proof decodes");
    {
        let war = rec_mut(&mut env, RecordKind::Warrant);
        set_field(war, 19, PccValue::Uint(100));
        set_field(war, 20, PccValue::Uint(200));
        set_field(war, 23, PccValue::Bytes(vec![0u8; 32]));
        set_field(war, 24, PccValue::Bytes(vec![0u8; 32]));
        let d = warrant_digest(war).unwrap().to_vec();
        set_field(war, 25, PccValue::Bytes(d));
    }
    {
        let auth = rec_mut(&mut env, RecordKind::Authorization);
        set_field(auth, 1, PccValue::Bytes(vec![0u8; 32]));
        set_field(auth, 12, PccValue::Bytes(vec![0u8; 32]));
        set_field(auth, 13, PccValue::Bytes(vec![0u8; 32]));
        let d = authorization_digest(auth).unwrap().to_vec();
        set_field(auth, 16, PccValue::Bytes(d));
    }
    encode(&env).expect("forged proof encodes")
}

/// Loads all enrolled device signer `(algorithm_id, encoded_public_key)` pairs
/// from `<repo>/.ord/signers/*` in deterministic sorted order.
pub fn load_repo_signer_keys(repo_dir: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    let signers_dir = repo_dir.join(".ord/signers");
    let mut keys = Vec::new();
    for entry in fs::read_dir(&signers_dir).expect("read .ord/signers") {
        let entry = entry.expect("signer entry");
        if !entry.file_type().expect("file type").is_file() {
            continue;
        }
        let bytes = fs::read(entry.path()).expect("read signer public key file");
        let pk_file = PublicKeyFile::decode(&bytes).expect("decode PublicKeyFile");
        keys.push((pk_file.key.alg().id().to_vec(), pk_file.key.encode()));
    }
    keys.sort();
    assert!(
        !keys.is_empty(),
        "expected at least one enrolled signer key"
    );
    keys
}

/// Builds `ProofTrustAnchors` from `(algorithm_id, encoded_public_key)` pairs.
/// Returns `None` if `keys` is empty or any key is malformed.
pub fn trust_anchors_from_signer_keys(
    keys: &[(Vec<u8>, Vec<u8>)],
    use_kernel_verifier: bool,
) -> Option<ProofTrustAnchors> {
    let trusted = keys
        .iter()
        .map(|(alg, encoded)| TrustedProofKey::new(alg.clone(), encoded.clone()).ok())
        .collect::<Option<Vec<_>>>()?;
    let anchors = ProofTrustAnchors::new(trusted).ok()?;
    Some(if use_kernel_verifier {
        anchors.with_verifier(Arc::new(KernelProofSignatureVerifier))
    } else {
        anchors
    })
}

/// Loads all enrolled device signer public keys from `<repo>/.ord/signers/*`.
/// When `use_kernel_verifier` is true, attaches a `pqvcs-kernel` signature verifier
/// so default-profile (`id-MLDSA87-ECDSA-P384-SHA512`) proofs verify end-to-end.
pub fn load_repo_trust_anchors(repo_dir: &Path, use_kernel_verifier: bool) -> ProofTrustAnchors {
    let keys = load_repo_signer_keys(repo_dir);
    trust_anchors_from_signer_keys(&keys, use_kernel_verifier).expect("trust anchors")
}
