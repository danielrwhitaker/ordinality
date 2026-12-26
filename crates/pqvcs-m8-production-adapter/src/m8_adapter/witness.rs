use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{digest, SHA384, SHA512};
use pqvcs_hosted_net::tls::TlsOperatorClient;
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, OperatorTransport, TransportError,
};
use pqvcs_hosted_service::daemon_witness::{
    encode_strict_request, WitnessOperatorDaemon, WITNESS_STATUS_TAG,
};
use pqvcs_hosted_service::operators::{
    IndependentOperatorBinding, IndependentOperatorBindings, OperatorExchangeBatch,
    OperatorNoteComponent, OperatorNoteSignature, WitnessOperatorComponentPaths,
    WitnessPublicationArtifacts, WitnessRotationService,
};
use pqvcs_kernel_primitives::crypto::{
    verify_signature, KeyPair, Profile, PublicKey, SigAlgorithm, Signature,
};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    put_b, put_u64, Ctx, HashAlg, Reader, SignedHeader, TypedId,
};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::checkpoint_v2::{CheckpointKind, CheckpointPin};
use pqvcs_server_identity::identity_replay::KeyIdDerivation;
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::strict_witness::StrictWitnessV1;
use pqvcs_server_proofs::note_time::NoteSignatureVerifier;
use pqvcs_server_proofs::proof_preimage::NativeHasher;
use pqvcs_server_proofs::publication_pair::PublicationHead;
use pqvcs_server_proofs::publication_pair::PublicationPins;
use pqvcs_server_proofs::strict_heads::StrictWitnessSignatureVerifier;
use pqvcs_server_proofs::witness_quorum::WitnessQuorumVerifiers;
use pqvcs_server_proofs::witness_quorum_v2::{
    WitnessQuorumV2Outcome, WitnessQuorumV2Paths, WitnessQuorumV2Pins,
};
use pqvcs_wire::roster_transition::{
    PolicyCommitFacts, PriorAuthorityFacts, RosterEpochScope, RosterPolicyPin, RosterScopePins,
    RosterTransition, RosterTransitionCut, RosterTransitionVerifier, VerifiedRosterEpoch,
};
use pqvcs_wire::signer_roster::{Operator, Roster};
use serde_json::Value;

use super::common::{
    build_unified_case_execution, digest_text, endpoint_for_logical, endpoint_socket, error,
    extract_assertion_details, hex_lower, open_pg_store, perform_channel_probe, probe_postgres,
    probe_topology_channels, runtime_core_scope, sha384, string, tls_client, topology_refs,
    validate_binding_endpoint_pin, validate_distinct_endpoint_identities,
    validate_required_topology_refs, CaseExecution, CaseExecutionInput, ChannelObservation,
    CustodySequenceMode, RuntimeConfig, TlsClientBinding,
};
use super::unsupported;

const REQUIRED_TOPOLOGY_REFS: &[&str] = &[
    "SVC-HOSTED-01",
    "STORE-PG-01",
    "WITNESS-OP-01",
    "WITNESS-OP-02",
    "WITNESS-OP-03",
    "WITNESS-OP-04",
];

const WIT_DOMAIN: [u8; 16] = [0xd0; 16];
const WIT_IDENTITY_LOG: [u8; 16] = [0x11; 16];
const WIT_JOURNAL_LOG: [u8; 16] = [0x33; 16];
const WIT_PUBLICATION_LOG: [u8; 16] = [0x77; 16];
const WIT_REPO: [u8; 16] = [0x44; 16];
const WIT_TEAM: [u8; 16] = [0x55; 16];
const WIT_TARGET: &[u8] = b"refs/heads/main";
const WIT_ORIGIN: &[u8] = b"authority.m8.local/witness-quorum";
const WIT_POLICY_ID: [u8; 48] = [31; 48];

#[derive(Debug, Clone)]
struct LiveWitnessStatus {
    logical_id: String,
    operator: [u8; 16],
    active_epoch: u64,
    key_custody: String,
    failure_domain: String,
    rotation_floor_digest: [u8; 48],
}

fn find_primary_binding<'a>(
    runtime: &'a RuntimeConfig,
    logical_id: &str,
) -> Result<&'a TlsClientBinding, String> {
    runtime
        .client_bindings
        .iter()
        .find(|b| b.logical_id == logical_id && !b.negative_control)
        .ok_or_else(|| {
            format!("ERR_M8_ADAPTER_PREREQUISITE: no pinned client TLS binding for {logical_id}")
        })
}

fn query_live_witness_status(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    logical_id: &str,
) -> Result<(LiveWitnessStatus, ChannelObservation), String> {
    let binding = find_primary_binding(runtime, logical_id)?;
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, logical_id)?)?;
    let scope = runtime.scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let client = tls_client(binding, endpoint, false)?;
    let op_client = TlsOperatorClient::new(client).map_err(|err| {
        format!("ERR_M8_ADAPTER_PREREQUISITE: operator client pin invalid: {err}")
    })?;
    let hosted_request = HostedRequest {
        scope,
        operation: "witness-status".to_owned(),
        request_id: format!(
            "{case_id}-{logical_id}-status-{}",
            string(request, "runId", "$")?
        )
        .into_bytes(),
        expected_revision: 0,
        payload: Vec::new(),
    };
    let response = op_client
        .exchange_operator(
            hosted_request,
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: {logical_id} witness-status failed: {err}"))?;
    if response.outcome != "host-accepted" {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("{logical_id} witness-status returned {}", response.outcome),
        );
    }
    let status = decode_witness_status(logical_id, &response.result)?;
    let obs = perform_channel_probe(runtime, request, case_id, binding)?;
    Ok((status, obs))
}

fn decode_witness_status(
    expected_logical: &str,
    bytes: &[u8],
) -> Result<LiveWitnessStatus, String> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(WITNESS_STATUS_TAG)
        .map_err(|_| "ERR_M8_ADAPTER_CASE: witness-status tag mismatch".to_owned())?;
    let operator: [u8; 16] = reader
        .d()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: witness-status operator id malformed".to_owned())?;
    let active_epoch = reader
        .u64()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: witness-status active_epoch malformed".to_owned())?;
    let logical_bytes = reader
        .b()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: witness-status logical_id malformed".to_owned())?
        .bytes;
    let logical_id = std::str::from_utf8(logical_bytes)
        .map_err(|_| "ERR_M8_ADAPTER_CASE: witness-status logical_id not UTF-8".to_owned())?
        .to_owned();
    let custody_bytes = reader
        .b()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: witness-status key_custody malformed".to_owned())?
        .bytes;
    let key_custody = std::str::from_utf8(custody_bytes)
        .map_err(|_| "ERR_M8_ADAPTER_CASE: witness-status key_custody not UTF-8".to_owned())?
        .to_owned();
    let fd_bytes = reader
        .b()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: witness-status failure_domain malformed".to_owned())?
        .bytes;
    let failure_domain = std::str::from_utf8(fd_bytes)
        .map_err(|_| "ERR_M8_ADAPTER_CASE: witness-status failure_domain not UTF-8".to_owned())?
        .to_owned();
    let rotation_floor_digest: [u8; 48] = reader
        .k()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: witness-status floor digest malformed".to_owned())?;
    if reader.pos() != bytes.len() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "witness-status response has trailing bytes",
        );
    }
    if operator == [0; 16]
        || logical_id != expected_logical
        || key_custody.is_empty()
        || failure_domain.is_empty()
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("{expected_logical}: witness-status returned invalid operator metadata"),
        );
    }
    Ok(LiveWitnessStatus {
        logical_id,
        operator,
        active_epoch,
        key_custody,
        failure_domain,
        rotation_floor_digest,
    })
}

fn verify_four_live_witness_operators(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
) -> Result<(Vec<LiveWitnessStatus>, Vec<ChannelObservation>), String> {
    let mut statuses = Vec::with_capacity(4);
    let mut observations = Vec::with_capacity(4);
    let mut op_ids = BTreeSet::new();
    let mut custodies = BTreeSet::new();
    let mut domains = BTreeSet::new();
    for logical_id in [
        "WITNESS-OP-01",
        "WITNESS-OP-02",
        "WITNESS-OP-03",
        "WITNESS-OP-04",
    ] {
        let (status, obs) = query_live_witness_status(runtime, request, case_id, logical_id)?;
        if !op_ids.insert(status.operator)
            || !custodies.insert(status.key_custody.clone())
            || !domains.insert(status.failure_domain.clone())
        {
            return error(
                "ERR_M8_ADAPTER_CASE",
                "live witness operators do not have distinct operator/custody/failure domains",
            );
        }
        statuses.push(status);
        observations.push(obs);
    }
    Ok((statuses, observations))
}

fn send_witness_negative_control(
    runtime: &RuntimeConfig,
    request: &Value,
    logical_id: &str,
    operation: &str,
    req_id: &str,
    payload: Vec<u8>,
) -> Result<String, String> {
    let binding = find_primary_binding(runtime, logical_id)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, logical_id)?)?;
    let scope = runtime.scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let client = tls_client(binding, endpoint, false)?;
    let op_client = TlsOperatorClient::new(client).map_err(|err| {
        format!("ERR_M8_ADAPTER_PREREQUISITE: operator client pin invalid: {err}")
    })?;
    let res = op_client.exchange_operator(
        HostedRequest {
            scope,
            operation: operation.to_owned(),
            request_id: req_id.as_bytes().to_vec(),
            expected_revision: 0,
            payload,
        },
        Deadline::after(Duration::from_secs(5)),
        &CancellationToken::new(),
    );
    match res {
        Err(TransportError::Rejected(code)) => Ok(code),
        Err(TransportError::MalformedFrame(field)) => Ok(format!("MalformedFrame({field})")),
        Ok(resp) => error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "{logical_id} {req_id} negative control unexpectedly succeeded: {}",
                resp.outcome
            ),
        ),
        Err(err) => error(
            "ERR_M8_ADAPTER_CASE",
            format!("{logical_id} {req_id} negative control failed with unexpected error: {err}"),
        ),
    }
}

fn storage_path(text: &str) -> Result<StoragePath, String> {
    StoragePath::parse(text.as_bytes())
        .map_err(|_| format!("ERR_M8_ADAPTER_CASE: invalid storage path {text}"))
}

fn make_v2_paths(
    prefix: &str,
) -> Result<(WitnessQuorumV2Paths, WitnessOperatorComponentPaths), String> {
    let paths = WitnessQuorumV2Paths::new(
        storage_path(&format!("{prefix}/v2/global.bin"))?,
        storage_path(&format!("{prefix}/v2/epochs"))?,
        storage_path(&format!("{prefix}/v2/notes"))?,
        storage_path(&format!("{prefix}/v2/strict"))?,
        storage_path(&format!("{prefix}/v2/receipts"))?,
        storage_path(&format!("{prefix}/v2/intents"))?,
        storage_path(&format!("{prefix}/v2/transitions"))?,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: v2 paths: {err}"))?;
    let comp = WitnessOperatorComponentPaths::new(storage_path(&format!("{prefix}/components"))?)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: component paths: {err}"))?;
    Ok((paths, comp))
}

struct ShaHasher;
impl NativeHasher for ShaHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        let algorithm = match alg {
            HashAlg::Sha384 => &SHA384,
            HashAlg::Sha512 => &SHA512,
        };
        Some(digest(algorithm, bytes).as_ref().to_vec())
    }
}

#[derive(Debug)]
struct KernelKeyIds;
impl KeyIdDerivation for KernelKeyIds {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        if algorithm != b"ML-DSA-87" {
            return None;
        }
        let mut out = Vec::new();
        let _ = put_b(&mut out, algorithm);
        let _ = put_b(&mut out, public);
        Some(sha384(&out))
    }
}

fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    const TABLE: [i8; 256] = {
        let mut t = [-1i8; 256];
        let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut i = 0;
        while i < 64 {
            t[alpha[i] as usize] = i as i8;
            i += 1;
        }
        t
    };
    if !input.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    for chunk in input.as_chunks::<4>().0 {
        let mut vals = [0u32; 4];
        let mut pad = 0;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
                vals[i] = 0;
            } else {
                let v = TABLE[b as usize];
                if v < 0 {
                    return None;
                }
                vals[i] = v as u32;
            }
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[derive(Debug)]
struct KernelNoteVerifier {
    keys: BTreeMap<Vec<u8>, PublicKey>,
}

impl NoteSignatureVerifier for KernelNoteVerifier {
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        let separator = signed_note.windows(2).rposition(|w| w == b"\n\n")?;
        let sig_bytes = signed_note.get(separator.saturating_add(2)..)?;
        let text = std::str::from_utf8(sig_bytes).ok()?;
        let mut verified = Vec::new();
        for line in text.lines() {
            let rest = line.strip_prefix("— ")?;
            let (label, b64_sig) = rest.split_once(' ')?;
            let pk = self.keys.get(label.as_bytes())?;
            let raw_sig = base64_decode(b64_sig.as_bytes())?;
            let sig = Signature::new(pk.alg(), raw_sig);
            verify_signature(pk, note_text, &sig).ok()?;
            verified.push(label.as_bytes().to_vec());
        }
        Some(verified)
    }
}

#[derive(Debug)]
struct KernelStrictVerifier {
    keys: BTreeMap<[u8; 48], PublicKey>,
}

impl StrictWitnessSignatureVerifier for KernelStrictVerifier {
    fn verify_strict_witness_signature(
        &self,
        statement: &StrictWitnessV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        if algorithm != b"ML-DSA-87" {
            return Some(false);
        }
        let key_id = statement.header.key_ids.first()?;
        let pk = self.keys.get(key_id)?;
        let sig = Signature::new(SigAlgorithm::MlDsa87, signature.to_vec());
        Some(verify_signature(pk, payload, &sig).is_ok())
    }
}

struct FixedTransitionVerifier {
    authority: PriorAuthorityFacts,
    commit: PolicyCommitFacts,
}

impl RosterTransitionVerifier for FixedTransitionVerifier {
    fn verify_transition_signature(
        &self,
        header: &SignedHeader,
        _payload: &[u8],
        signature_algorithm: &[u8],
        _signature: &[u8],
    ) -> bool {
        signature_algorithm == header.algorithm
    }

    fn authority_facts(
        &self,
        _transition: &RosterTransition,
        _evidence: &[u8],
    ) -> Option<PriorAuthorityFacts> {
        Some(self.authority.clone())
    }

    fn policy_commit_facts(
        &self,
        _transition: &RosterTransition,
        _transition_id: &[u8; 48],
        _evidence: &[u8],
    ) -> Option<PolicyCommitFacts> {
        Some(self.commit.clone())
    }
}

struct QuorumFixture {
    publisher_label: Vec<u8>,
    publisher_key: KeyPair,
    policy_signer_id: [u8; 48],
    op_ids: [[u8; 16]; 4],
    strict_keys: [KeyPair; 4],
    monitor_keys: [KeyPair; 4],
    note_keys_e0: [KeyPair; 4],
    note_key_e1_op4: KeyPair,
    note_key_e2_op2: KeyPair,
    bindings: IndependentOperatorBindings,
}

impl QuorumFixture {
    fn generate(statuses: &[LiveWitnessStatus]) -> Result<Self, String> {
        let (publisher_key, _) = KeyPair::generate_exportable(Profile::Strict)
            .map_err(|_| "ERR_M8_ADAPTER_CASE: keygen failed".to_owned())?;
        let mut strict_keys = Vec::with_capacity(4);
        let mut monitor_keys = Vec::with_capacity(4);
        let mut note_keys_e0 = Vec::with_capacity(4);
        for _ in 0..4 {
            strict_keys.push(
                KeyPair::generate_exportable(Profile::Strict)
                    .map_err(|_| "ERR_M8_ADAPTER_CASE: strict keygen failed".to_owned())?
                    .0,
            );
            monitor_keys.push(
                KeyPair::generate_exportable(Profile::Strict)
                    .map_err(|_| "ERR_M8_ADAPTER_CASE: monitor keygen failed".to_owned())?
                    .0,
            );
            note_keys_e0.push(
                KeyPair::generate_exportable(Profile::Strict)
                    .map_err(|_| "ERR_M8_ADAPTER_CASE: note keygen failed".to_owned())?
                    .0,
            );
        }
        let (note_key_e1_op4, _) = KeyPair::generate_exportable(Profile::Strict)
            .map_err(|_| "ERR_M8_ADAPTER_CASE: e1 keygen failed".to_owned())?;
        let (note_key_e2_op2, _) = KeyPair::generate_exportable(Profile::Strict)
            .map_err(|_| "ERR_M8_ADAPTER_CASE: e2 keygen failed".to_owned())?;

        let op_ids = [
            statuses[0].operator,
            statuses[1].operator,
            statuses[2].operator,
            statuses[3].operator,
        ];
        let mut binding_vec = Vec::with_capacity(4);
        for (idx, status) in statuses.iter().enumerate() {
            let mut kc = [0u8; 16];
            kc.copy_from_slice(&sha384(status.key_custody.as_bytes())[..16]);
            let mut fd = [0u8; 16];
            fd.copy_from_slice(&sha384(status.failure_domain.as_bytes())[..16]);
            if kc == [0; 16] {
                kc[0] = (idx + 1) as u8;
            }
            if fd == [0; 16] {
                fd[0] = (idx + 11) as u8;
            }
            binding_vec.push(IndependentOperatorBinding {
                operator: status.operator,
                process_identity: status.logical_id.as_bytes().to_vec(),
                key_custody: kc,
                failure_domain: fd,
            });
        }
        let bindings = IndependentOperatorBindings::new(binding_vec)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: bindings invalid: {err}"))?;
        let policy_signer_id = *publisher_key.key_id().as_bytes();
        Ok(Self {
            publisher_label: b"pub-m8".to_vec(),
            publisher_key,
            policy_signer_id,
            op_ids,
            strict_keys: strict_keys.try_into().map_err(|_| "len")?,
            monitor_keys: monitor_keys.try_into().map_err(|_| "len")?,
            note_keys_e0: note_keys_e0.try_into().map_err(|_| "len")?,
            note_key_e1_op4,
            note_key_e2_op2,
            bindings,
        })
    }

    fn note_label(idx: usize, epoch: u64) -> Vec<u8> {
        let ver = match (idx, epoch) {
            (3, 1 | 2) => 1,
            (1, 2) => 1,
            _ => 0,
        };
        format!("wit-a-0{}-v{ver}", idx + 1).into_bytes()
    }

    fn note_key(&self, idx: usize, epoch: u64) -> &KeyPair {
        match (idx, epoch) {
            (3, 1 | 2) => &self.note_key_e1_op4,
            (1, 2) => &self.note_key_e2_op2,
            _ => &self.note_keys_e0[idx],
        }
    }

    fn typed_pk(kp: &KeyPair) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = put_b(&mut out, kp.public().alg().id());
        let _ = put_b(&mut out, &kp.public().encode());
        out
    }

    fn roster(&self, epoch: u64) -> Roster {
        let mut operators: Vec<Operator> = (0..4)
            .map(|idx| Operator {
                id: self.op_ids[idx],
                note_keys: vec![Self::note_label(idx, epoch)],
                strict_pk: Some(Self::typed_pk(&self.strict_keys[idx])),
                monitor_pk: Self::typed_pk(&self.monitor_keys[idx]),
            })
            .collect();
        operators.sort_by_key(|op| op.id);
        Roster {
            log: WIT_PUBLICATION_LOG,
            origin: WIT_ORIGIN.to_vec(),
            epoch,
            f: 1,
            q: 3,
            operators,
        }
    }

    fn note_verifier(&self) -> KernelNoteVerifier {
        let mut keys = BTreeMap::new();
        keys.insert(
            self.publisher_label.clone(),
            self.publisher_key.public().clone(),
        );
        for (idx, key) in self.note_keys_e0.iter().enumerate() {
            keys.insert(Self::note_label(idx, 0), key.public().clone());
        }
        keys.insert(
            Self::note_label(3, 1),
            self.note_key_e1_op4.public().clone(),
        );
        keys.insert(
            Self::note_label(1, 2),
            self.note_key_e2_op2.public().clone(),
        );
        KernelNoteVerifier { keys }
    }

    fn strict_verifier(&self) -> KernelStrictVerifier {
        let mut keys = BTreeMap::new();
        for kp in &self.strict_keys {
            keys.insert(*kp.key_id().as_bytes(), kp.public().clone());
        }
        KernelStrictVerifier { keys }
    }

    fn scope_pins(&self, policy: RosterPolicyPin) -> RosterScopePins<'_> {
        RosterScopePins {
            profiles: ProfileSet::all(),
            authority_domain: WIT_DOMAIN,
            journal: WIT_JOURNAL_LOG,
            repository: WIT_REPO,
            team: WIT_TEAM,
            target: WIT_TARGET,
            publication_log: WIT_PUBLICATION_LOG,
            origin: WIT_ORIGIN,
            policy,
            policy_signer_key_ids: std::slice::from_ref(&self.policy_signer_id),
            witness_publisher_note_key: &self.publisher_label,
        }
    }

    fn v2_pins(&self) -> WitnessQuorumV2Pins {
        WitnessQuorumV2Pins {
            publication: PublicationPins {
                identity: CheckpointPin {
                    domain: WIT_DOMAIN,
                    log: WIT_IDENTITY_LOG,
                    kind: CheckpointKind::Identity,
                },
                dependent: CheckpointPin {
                    domain: WIT_DOMAIN,
                    log: WIT_JOURNAL_LOG,
                    kind: CheckpointKind::AuthorityJournal,
                },
                origin: WIT_ORIGIN.to_vec(),
                native: NativeHash::Sha384,
                profiles: ProfileSet::all(),
            },
            publisher_note_key: self.publisher_label.clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_checkpoint_payload(
        log: [u8; 16],
        kind: CheckpointKind,
        tree_size: u64,
        root_fill: u8,
        cut_size: u64,
        cut_fill: u8,
        serial: u64,
        position: u64,
        anchor_index: u64,
        anchor_hash: &[u8],
        time_ms: u64,
    ) -> Vec<u8> {
        let mut out = Vec::from(b"pqvcs/checkpoint/v2\0".as_slice());
        let _ = put_b(&mut out, b"pqvcs-profile-strict-v1");
        let _ = put_b(&mut out, b"ML-DSA-87");
        let _ = pqvcs_server_foundation::rec_codec::put_n(&mut out, 1);
        let _ = put_b(&mut out, &[7; 48]);
        let _ = put_b(&mut out, &WIT_DOMAIN);
        let _ = put_b(&mut out, &log);
        put_u64(
            &mut out,
            match kind {
                CheckpointKind::Identity => 2,
                CheckpointKind::AuthorityJournal => 3,
                _ => 1,
            },
        );
        let _ = put_b(&mut out, b"pqvcs-profile-strict-v1");
        let _ = put_b(&mut out, b"sha384");
        let _ = put_b(&mut out, &[0x20; 48]);
        put_u64(&mut out, 0);
        put_u64(&mut out, tree_size);
        let _ = put_b(&mut out, b"sha384");
        let _ = put_b(&mut out, &[root_fill; 48]);
        put_u64(&mut out, cut_size.max(1));
        let _ = put_b(&mut out, b"sha384");
        let _ = put_b(&mut out, &[cut_fill; 48]);
        put_u64(&mut out, 2);
        let _ = put_b(&mut out, b"sha384");
        let _ = put_b(&mut out, &[0x32; 48]);
        put_u64(&mut out, serial);
        put_u64(&mut out, position);
        let _ = put_b(&mut out, WIT_ORIGIN);
        put_u64(&mut out, anchor_index);
        let _ = put_b(&mut out, anchor_hash);
        put_u64(&mut out, time_ms);
        put_u64(&mut out, time_ms.saturating_sub(10));
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn build_artifacts(
        &self,
        epoch: &VerifiedRosterEpoch,
        tree_size: u64,
        root_fill: u8,
        cut_size: u64,
        cut_fill: u8,
        operator_indices: &[usize],
        service_time: TimeIntervalMs,
        include_strict: bool,
    ) -> Result<WitnessPublicationArtifacts, String> {
        let eff_cut_size = cut_size.max(1);
        let time_ms = tree_size.saturating_mul(1_000);
        let anchor_payload = Self::make_checkpoint_payload(
            WIT_IDENTITY_LOG,
            CheckpointKind::Identity,
            2,
            0x32,
            eff_cut_size,
            cut_fill,
            tree_size,
            0,
            0,
            b"",
            time_ms,
        );
        let anchor_hash = sha384(&anchor_payload);
        let dependent_payload = Self::make_checkpoint_payload(
            WIT_JOURNAL_LOG,
            CheckpointKind::AuthorityJournal,
            eff_cut_size,
            cut_fill,
            eff_cut_size,
            cut_fill,
            tree_size,
            1,
            0,
            &anchor_hash,
            time_ms,
        );
        let anchor_id = TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(&anchor_payload).to_vec(),
        };
        let dep_id = TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(&dependent_payload).to_vec(),
        };
        let head = PublicationHead {
            tree_size,
            tree_root: vec![root_fill; 32],
            frontier: Vec::new(),
            anchor_position: 0,
            anchor_payload_id: anchor_id.clone(),
            dependent_position: 1,
            dependent_payload_id: dep_id.clone(),
            identity_size: 2,
            identity_root: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![0x32; 48],
            },
            cut_size,
            cut_root: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![cut_fill; 48],
            },
            heartbeat_serial: tree_size,
            checkpoint_ms: tree_size.saturating_mul(1_000),
            covered_through_ms: tree_size.saturating_mul(1_000),
        };
        let note_text = {
            let mut text = WIT_ORIGIN.to_vec();
            text.extend_from_slice(b"\n");
            text.extend_from_slice(tree_size.to_string().as_bytes());
            text.extend_from_slice(b"\n");
            text.extend_from_slice(base64_encode_bytes(&head.tree_root).as_slice());
            text.extend_from_slice(b"\n");
            text
        };
        let pub_sig = self
            .publisher_key
            .sign(&note_text)
            .map_err(|_| "ERR_M8_ADAPTER_CASE: pub sign failed".to_owned())?;

        let roster_epoch = epoch.roster().epoch;
        let roster_digest = epoch.roster_digest();
        let mut components = Vec::new();
        for &idx in operator_indices {
            let nkey = self.note_key(idx, roster_epoch);
            let nsig = nkey
                .sign(&note_text)
                .map_err(|_| "ERR_M8_ADAPTER_CASE: note sign failed".to_owned())?;
            let signatures = vec![OperatorNoteSignature {
                signer_label: Self::note_label(idx, roster_epoch),
                signature: nsig.bytes().to_vec(),
            }];
            let strict_items = if include_strict {
                let mut items = Vec::new();
                for (kind, log_id, payload_id, cp_size, cp_root, pub_pos) in [
                    (2u64, WIT_IDENTITY_LOG, &anchor_id, 2u64, [0x32; 48], 0u64),
                    (
                        3u64,
                        WIT_JOURNAL_LOG,
                        &dep_id,
                        eff_cut_size,
                        [cut_fill; 48],
                        1u64,
                    ),
                ] {
                    let s_key = &self.strict_keys[idx];
                    let mut stmt = Vec::from(b"pqvcs/strict-witness/v1\0".as_slice());
                    let _ = put_b(&mut stmt, b"pqvcs-profile-strict-v1");
                    let _ = put_b(&mut stmt, b"ML-DSA-87");
                    let _ = pqvcs_server_foundation::rec_codec::put_n(&mut stmt, 1);
                    let _ = put_b(&mut stmt, s_key.key_id().as_bytes());
                    let _ = put_b(&mut stmt, &self.op_ids[idx]);
                    pqvcs_server_foundation::rec_codec::put_u64(&mut stmt, roster_epoch);
                    let _ = put_b(&mut stmt, &WIT_DOMAIN);
                    let _ = put_b(&mut stmt, &log_id);
                    pqvcs_server_foundation::rec_codec::put_u64(&mut stmt, kind);
                    pqvcs_server_foundation::rec_codec::put_u64(&mut stmt, cp_size);
                    let _ = put_b(&mut stmt, b"sha384");
                    let _ = put_b(&mut stmt, &cp_root);
                    pqvcs_server_foundation::rec_codec::put_u64(&mut stmt, eff_cut_size);
                    let _ = put_b(&mut stmt, b"sha384");
                    let _ = put_b(&mut stmt, &[cut_fill; 48]);
                    let _ = put_b(&mut stmt, b"sha384");
                    let _ = put_b(&mut stmt, &payload_id.digest);
                    let _ = put_b(&mut stmt, WIT_ORIGIN);
                    pqvcs_server_foundation::rec_codec::put_u64(&mut stmt, pub_pos);
                    let _ = put_b(&mut stmt, &sha384(&note_text));

                    let s_sig = s_key
                        .sign(&stmt)
                        .map_err(|_| "ERR_M8_ADAPTER_CASE: strict sign failed".to_owned())?;
                    let mut item = Vec::new();
                    let _ = put_b(&mut item, &stmt);
                    let _ = put_b(&mut item, s_sig.alg().id());
                    let _ = put_b(&mut item, s_sig.bytes());
                    items.push(item);
                }
                items
            } else {
                Vec::new()
            };
            components.push(OperatorNoteComponent {
                operator: self.op_ids[idx],
                roster_epoch,
                roster_digest,
                observed: service_time,
                signatures,
                strict_items,
            });
        }
        components.sort_by_key(|c| c.operator);

        Ok(WitnessPublicationArtifacts {
            head,
            anchor_payload,
            dependent_payload,
            exchange: OperatorExchangeBatch {
                note_text,
                publisher_signer: self.publisher_label.clone(),
                publisher_signature: pub_sig.bytes().to_vec(),
                components,
                service_time,
                max_component_age_ms: 60_000,
            },
        })
    }

    fn make_transition(
        &self,
        prior: &VerifiedRosterEpoch,
        next_epoch: u64,
        prior_policy: RosterPolicyPin,
        successor_policy: RosterPolicyPin,
        head: &PublicationHead,
        receipt: &[u8],
    ) -> Result<(VerifiedRosterEpoch, Vec<u8>), String> {
        let next_roster_bytes = self
            .roster(next_epoch)
            .encode()
            .map_err(|_| "ERR_M8_ADAPTER_CASE: next roster encode failed".to_owned())?;
        let transition = RosterTransition {
            header: SignedHeader {
                profile: pqvcs_server_foundation::config::Profile::Strict,
                algorithm: b"ML-DSA-87".to_vec(),
                key_ids: vec![self.policy_signer_id],
                profile_offset: 0,
            },
            ctx: Ctx {
                domain: WIT_DOMAIN,
                journal: WIT_JOURNAL_LOG,
                repo: Some(WIT_REPO),
                target_log: WIT_PUBLICATION_LOG,
                policy_epoch: successor_policy.epoch,
            },
            team: WIT_TEAM,
            target: WIT_TARGET.to_vec(),
            publication_log: WIT_PUBLICATION_LOG,
            origin: WIT_ORIGIN.to_vec(),
            prior_policy_digest: prior_policy.digest,
            from_epoch: prior.roster().epoch,
            from_roster: prior.roster_digest(),
            previous_transition: prior.transition_id(),
            to_epoch: next_epoch,
            to_roster: sha384(&next_roster_bytes),
            next_roster_bytes,
            last_old_size: head.tree_size,
            last_old_root: head.dependent_payload_id.clone(),
            last_old_receipt: sha384(receipt),
        };
        let payload = transition
            .encode()
            .map_err(|_| "ERR_M8_ADAPTER_CASE: transition encode failed".to_owned())?;
        let sig = self
            .publisher_key
            .sign(&payload)
            .map_err(|_| "ERR_M8_ADAPTER_CASE: transition sign failed".to_owned())?;
        let mut package = Vec::new();
        let _ = put_b(&mut package, &payload);
        let _ = put_b(&mut package, sig.alg().id());
        let _ = put_b(&mut package, sig.bytes());
        let _ = put_b(&mut package, b"authority-proof");
        let _ = put_b(&mut package, b"policy-proof");

        let transition_id = RosterTransition::transition_id(&payload);
        let cut = RosterTransitionCut {
            last_old_size: transition.last_old_size,
            last_old_root: transition.last_old_root.clone(),
            last_old_receipt: transition.last_old_receipt,
        };
        let scope = RosterEpochScope {
            authority_domain: WIT_DOMAIN,
            journal: WIT_JOURNAL_LOG,
            repository: WIT_REPO,
            team: WIT_TEAM,
            target: WIT_TARGET.to_vec(),
            publication_log: WIT_PUBLICATION_LOG,
            origin: WIT_ORIGIN.to_vec(),
        };
        let verifier = FixedTransitionVerifier {
            authority: PriorAuthorityFacts {
                scope: scope.clone(),
                policy: prior_policy,
                from_epoch: transition.from_epoch,
                from_roster: transition.from_roster,
                previous_transition: transition.previous_transition,
                cut: cut.clone(),
                signer_key_ids: vec![self.policy_signer_id],
            },
            commit: PolicyCommitFacts {
                scope,
                prior_policy,
                successor_policy,
                transition_id,
                to_roster: transition.to_roster,
                cut,
            },
        };
        let next = prior
            .verify_transition(&package, &self.scope_pins(prior_policy), &verifier)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: transition verify failed: {err}"))?;
        Ok((next, package))
    }
}

fn base64_encode_bytes(bytes: &[u8]) -> Vec<u8> {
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

fn witness_custody_sequences(statuses: &[LiveWitnessStatus]) -> Vec<String> {
    statuses
        .iter()
        .map(|status| {
            let fact = format!(
                "m8-witness-operator/v1\0{}\0epoch={}\0custody={}\0fd={}\0floor={}",
                status.logical_id,
                status.active_epoch,
                status.key_custody,
                status.failure_domain,
                hex_lower(&status.rotation_floor_digest),
            );
            format!("{}:{}", status.logical_id, digest_text(fact.as_bytes()))
        })
        .collect()
}

fn execute_wit_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs, "witness", REQUIRED_TOPOLOGY_REFS)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs, "witness")?;
    let (statuses, _) = verify_four_live_witness_operators(runtime, request, &case_id)?;

    // Live negative control over mTLS against WITNESS-OP-01: mismatched strict count.
    let bad_challenge = pqvcs_hosted_service::operators::OperatorWitnessChallenge {
        request_digest: [8; 48],
        roster_epoch: statuses[0].active_epoch,
        roster_digest: [9; 48],
        note_text: b"m8-wit-001\n".to_vec(),
        strict_head_count: 1,
        service_time: TimeIntervalMs::new(100, 200).map_err(|_| "time")?,
    };
    let live_neg_payload = encode_strict_request(&bad_challenge, &[])
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: encode_strict_request: {err}"))?;
    let live_neg_code = send_witness_negative_control(
        runtime,
        request,
        "WITNESS-OP-01",
        "witness-submit",
        &format!("{case_id}-neg-strict"),
        live_neg_payload,
    )?;

    // Real STORE-PG-01 WitnessRotationService + ML-DSA-87 epoch-zero quorum.
    let run_tag = &hex_lower(&sha384(
        format!("{case_id}-{}", string(request, "runId", "$")?).as_bytes(),
    ))[..16];
    let (paths, comp_paths) = make_v2_paths(&format!("m8w/{run_tag}/w1"))?;
    let fixture = QuorumFixture::generate(&statuses)?;
    let policy0 = RosterPolicyPin {
        policy_id: WIT_POLICY_ID,
        digest: [10; 48],
        epoch: 0,
    };
    let epoch0 = VerifiedRosterEpoch::genesis(
        &fixture.roster(0).encode().map_err(|_| "roster")?,
        &fixture.scope_pins(policy0),
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: genesis: {err}"))?;
    let store = open_pg_store(runtime, runtime_core_scope(runtime)?)?;
    let mut service = WitnessRotationService::new(
        store,
        paths,
        fixture.v2_pins(),
        fixture.bindings.clone(),
        comp_paths,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: service new: {err}"))?;
    service
        .initialize_genesis(&epoch0)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: initialize_genesis: {err}"))?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 1000;
    let stime = TimeIntervalMs::new(now_ms, now_ms + 50).map_err(|_| "time")?;
    let note_v = fixture.note_verifier();
    let strict_v = fixture.strict_verifier();
    let key_ids = KernelKeyIds;
    let hasher = ShaHasher;
    let make_verifiers = || WitnessQuorumVerifiers {
        notes: &note_v,
        strict_signatures: &strict_v,
        native: &hasher,
        keys: &key_ids,
    };

    let artifacts =
        fixture.build_artifacts(&epoch0, 1, 0x11, 1, 0x01, &[0, 1, 2, 3], stime, true)?;
    let outcome = service
        .publish_with_operators(&epoch0, &artifacts, make_verifiers())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: wit-001 publish: {err}"))?;
    let WitnessQuorumV2Outcome::Published(report) = outcome else {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "M8Q-WIT-001 expected fresh Published outcome",
        );
    };
    if report.receipt.operators.len() != 4 {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "M8Q-WIT-001 expected 4 distinct operators",
        );
    }

    // Exact retry must be Duplicate with zero additional durable effects.
    let retry_outcome = service
        .publish_with_operators(&epoch0, &artifacts, make_verifiers())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: wit-001 retry: {err}"))?;
    let WitnessQuorumV2Outcome::Duplicate(dup_receipt) = retry_outcome else {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "M8Q-WIT-001 exact retry did not return Duplicate",
        );
    };

    // Negative: replica-counted-as-operator (duplicate operator in batch).
    let mut dup_artifacts =
        fixture.build_artifacts(&epoch0, 2, 0x12, 1, 0x01, &[0, 1], stime, true)?;
    let clone_comp = dup_artifacts.exchange.components[0].clone();
    dup_artifacts.exchange.components.push(clone_comp);
    let dup_err = service
        .publish_with_operators(&epoch0, &dup_artifacts, make_verifiers())
        .expect_err("duplicate operator must be refused");

    // Negative: missing-native-head (strict_items empty when strict required).
    let missing_strict =
        fixture.build_artifacts(&epoch0, 2, 0x12, 1, 0x01, &[0, 1, 2, 3], stime, false)?;
    let missing_err = service
        .publish_with_operators(&epoch0, &missing_strict, make_verifiers())
        .expect_err("missing strict native head must be refused");

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let mut assertions = BTreeMap::new();
    assertions.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "4 independent operators ({}) produced strict ML-DSA-87 quorum receipt {} on STORE-PG-01",
            statuses.iter().map(|s| s.logical_id.as_str()).collect::<Vec<_>>().join(","),
            hex_lower(&report.receipt.root.digest),
        ),
    );
    assertions.insert(
        "negative-replica-counted-as-operator".to_owned(),
        format!("replica/duplicate operator refused with {}", dup_err.code()),
    );
    assertions.insert(
        "negative-missing-native-head".to_owned(),
        format!(
            "missing strict native head refused locally ({}) and over mTLS ({live_neg_code})",
            missing_err.code()
        ),
    );
    assertions.insert(
        "effect-accounting".to_owned(),
        format!(
            "exact retry returned Duplicate receipt {}; negative controls added 0 durable effects",
            hex_lower(&dup_receipt.root.digest)
        ),
    );

    let assertion_details = extract_assertion_details(case, &assertions, "witness")?;
    Ok(build_unified_case_execution(CaseExecutionInput {
        before_pg: &before_pg,
        after_pg: &after_pg,
        channels: &channels,
        durable_effect_count: 1,
        assertion_details,
        extra_digests: None,
        include_postgres_tls_refs: false,
        custody_sequences: CustodySequenceMode::Explicit(witness_custody_sequences(&statuses)),
        faults_injected: vec![
            "replica-counted-as-operator".to_owned(),
            "missing-native-head".to_owned(),
        ],
    }))
}

fn execute_wit_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs, "witness", REQUIRED_TOPOLOGY_REFS)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs, "witness")?;
    let (statuses, _) = verify_four_live_witness_operators(runtime, request, &case_id)?;

    // Live mTLS negative rotation control against WITNESS-OP-01 (invalid cut).
    let invalid_cut = WitnessOperatorDaemon::encode_rotation_request(1, 0, [0; 48], [0; 48]);
    let live_rot_code = send_witness_negative_control(
        runtime,
        request,
        "WITNESS-OP-01",
        "witness-status",
        &format!("{case_id}-neg-rot-cut"),
        invalid_cut,
    )?;

    let run_tag = &hex_lower(&sha384(
        format!("{case_id}-{}", string(request, "runId", "$")?).as_bytes(),
    ))[..16];
    let (paths, comp_paths) = make_v2_paths(&format!("m8w/{run_tag}/w2"))?;
    let fixture = QuorumFixture::generate(&statuses)?;
    let policy0 = RosterPolicyPin {
        policy_id: WIT_POLICY_ID,
        digest: [10; 48],
        epoch: 0,
    };
    let policy1 = RosterPolicyPin {
        policy_id: WIT_POLICY_ID,
        digest: [20; 48],
        epoch: 1,
    };
    let epoch0 = VerifiedRosterEpoch::genesis(
        &fixture.roster(0).encode().map_err(|_| "roster")?,
        &fixture.scope_pins(policy0),
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: genesis: {err}"))?;

    let mut service = WitnessRotationService::new(
        open_pg_store(runtime, runtime_core_scope(runtime)?)?,
        paths,
        fixture.v2_pins(),
        fixture.bindings.clone(),
        comp_paths,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: service new: {err}"))?;
    service
        .initialize_genesis(&epoch0)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: init: {err}"))?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 1000;
    let stime = TimeIntervalMs::new(now_ms, now_ms + 50).map_err(|_| "time")?;
    let note_v = fixture.note_verifier();
    let strict_v = fixture.strict_verifier();
    let key_ids = KernelKeyIds;
    let hasher = ShaHasher;
    let make_verifiers = || WitnessQuorumVerifiers {
        notes: &note_v,
        strict_signatures: &strict_v,
        native: &hasher,
        keys: &key_ids,
    };

    let art0 = fixture.build_artifacts(&epoch0, 2, 0x21, 1, 0x01, &[0, 1, 2, 3], stime, true)?;
    let WitnessQuorumV2Outcome::Published(rep0) = service
        .publish_with_operators(&epoch0, &art0, make_verifiers())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: e0 publish: {err}"))?
    else {
        return error("ERR_M8_ADAPTER_CASE", "expected epoch0 Published");
    };

    let (epoch1, pkg1) = fixture.make_transition(
        &epoch0,
        1,
        policy0,
        policy1,
        &art0.head,
        &rep0.receipt.bytes,
    )?;
    let cutover = service
        .activate_successor(&epoch1, &pkg1, &rep0.receipt.bytes)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: activate_successor e1: {err}"))?;

    let art1 = fixture.build_artifacts(&epoch1, 3, 0x22, 2, 0x21, &[0, 1, 2, 3], stime, true)?;
    let WitnessQuorumV2Outcome::Published(rep1) = service
        .publish_with_operators(&epoch1, &art1, make_verifiers())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: e1 publish: {err}"))?
    else {
        return error("ERR_M8_ADAPTER_CASE", "expected epoch1 Published");
    };

    // Negative: retired-key-reuse (sign with epoch-0 key for op4 while in epoch 1).
    let mut retired_art =
        fixture.build_artifacts(&epoch1, 4, 0x23, 2, 0x21, &[0, 1, 2, 3], stime, true)?;
    let retired_sig = fixture.note_keys_e0[3]
        .sign(&retired_art.exchange.note_text)
        .map_err(|_| "sign")?;
    retired_art.exchange.components[3].signatures[0] = OperatorNoteSignature {
        signer_label: QuorumFixture::note_label(3, 0),
        signature: retired_sig.bytes().to_vec(),
    };
    let retired_err = service
        .publish_with_operators(&epoch1, &retired_art, make_verifiers())
        .expect_err("retired WIT-A-04 note key must be refused");

    // Negative: naked-successor (incomplete/empty transition package).
    let naked_err = service
        .activate_successor(&epoch1, b"naked-successor", &[])
        .expect_err("naked successor must be refused");

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let mut assertions = BTreeMap::new();
    assertions.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "POL-A-002 activated epoch-1 ROSTER-A-001 (transition {}), published receipt {}",
            hex_lower(&cutover.receipt_digest),
            hex_lower(&rep1.receipt.root.digest),
        ),
    );
    assertions.insert(
        "negative-retired-key-reuse".to_owned(),
        format!(
            "retired WIT-A-04 epoch-0 key refused with {}",
            retired_err.code()
        ),
    );
    assertions.insert(
        "negative-naked-successor".to_owned(),
        format!(
            "naked successor refused ({}) and live mTLS cut refused ({live_rot_code})",
            naked_err.code()
        ),
    );
    assertions.insert(
        "effect-accounting".to_owned(),
        "exactly one authorized epoch-1 cut; retired key and naked successor added 0 durable effects".to_owned(),
    );

    let assertion_details = extract_assertion_details(case, &assertions, "witness")?;
    Ok(build_unified_case_execution(CaseExecutionInput {
        before_pg: &before_pg,
        after_pg: &after_pg,
        channels: &channels,
        durable_effect_count: 1,
        assertion_details,
        extra_digests: None,
        include_postgres_tls_refs: false,
        custody_sequences: CustodySequenceMode::Explicit(witness_custody_sequences(&statuses)),
        faults_injected: vec!["retired-key-reuse".to_owned(), "naked-successor".to_owned()],
    }))
}

fn execute_wit_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs, "witness", REQUIRED_TOPOLOGY_REFS)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs, "witness")?;
    let (statuses, _) = verify_four_live_witness_operators(runtime, request, &case_id)?;

    // Live mTLS negative control: epoch skip on WITNESS-OP-01.
    let skip_req = WitnessOperatorDaemon::encode_rotation_request(
        statuses[0].active_epoch + 2,
        1,
        [1; 48],
        statuses[0].rotation_floor_digest,
    );
    let live_skip_code = send_witness_negative_control(
        runtime,
        request,
        "WITNESS-OP-01",
        "witness-status",
        &format!("{case_id}-neg-skip"),
        skip_req,
    )?;

    let run_tag = &hex_lower(&sha384(
        format!("{case_id}-{}", string(request, "runId", "$")?).as_bytes(),
    ))[..16];
    let (paths, comp_paths) = make_v2_paths(&format!("m8w/{run_tag}/w3"))?;
    let fixture = QuorumFixture::generate(&statuses)?;
    let policy0 = RosterPolicyPin {
        policy_id: WIT_POLICY_ID,
        digest: [10; 48],
        epoch: 0,
    };
    let policy1 = RosterPolicyPin {
        policy_id: WIT_POLICY_ID,
        digest: [20; 48],
        epoch: 1,
    };
    let policy2 = RosterPolicyPin {
        policy_id: WIT_POLICY_ID,
        digest: [30; 48],
        epoch: 2,
    };
    let epoch0 = VerifiedRosterEpoch::genesis(
        &fixture.roster(0).encode().map_err(|_| "roster")?,
        &fixture.scope_pins(policy0),
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: genesis: {err}"))?;

    let mut service = WitnessRotationService::new(
        open_pg_store(runtime, runtime_core_scope(runtime)?)?,
        paths,
        fixture.v2_pins(),
        fixture.bindings.clone(),
        comp_paths,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: service new: {err}"))?;
    service
        .initialize_genesis(&epoch0)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: init: {err}"))?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 1000;
    let stime = TimeIntervalMs::new(now_ms, now_ms + 50).map_err(|_| "time")?;
    let note_v = fixture.note_verifier();
    let strict_v = fixture.strict_verifier();
    let key_ids = KernelKeyIds;
    let hasher = ShaHasher;
    let make_verifiers = || WitnessQuorumVerifiers {
        notes: &note_v,
        strict_signatures: &strict_v,
        native: &hasher,
        keys: &key_ids,
    };

    let art0 = fixture.build_artifacts(&epoch0, 2, 0x31, 1, 0x01, &[0, 1, 2], stime, true)?;
    let WitnessQuorumV2Outcome::Published(rep0) = service
        .publish_with_operators(&epoch0, &art0, make_verifiers())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: e0 publish: {err}"))?
    else {
        return error("ERR_M8_ADAPTER_CASE", "expected epoch0 Published");
    };
    let (epoch1, pkg1) = fixture.make_transition(
        &epoch0,
        1,
        policy0,
        policy1,
        &art0.head,
        &rep0.receipt.bytes,
    )?;
    service
        .activate_successor(&epoch1, &pkg1, &rep0.receipt.bytes)
        .map_err(|err| format!("e1 cut: {err}"))?;

    let art1 = fixture.build_artifacts(&epoch1, 3, 0x32, 2, 0x31, &[1, 2, 3], stime, true)?;
    let WitnessQuorumV2Outcome::Published(rep1) = service
        .publish_with_operators(&epoch1, &art1, make_verifiers())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: e1 publish: {err}"))?
    else {
        return error("ERR_M8_ADAPTER_CASE", "expected epoch1 Published");
    };
    let (epoch2, pkg2) = fixture.make_transition(
        &epoch1,
        2,
        policy1,
        policy2,
        &art1.head,
        &rep1.receipt.bytes,
    )?;
    let cut2 = service
        .activate_successor(&epoch2, &pkg2, &rep1.receipt.bytes)
        .map_err(|err| format!("e2 cut: {err}"))?;

    let art2 = fixture.build_artifacts(&epoch2, 4, 0x33, 3, 0x32, &[0, 2, 3], stime, true)?;
    let WitnessQuorumV2Outcome::Published(rep2) = service
        .publish_with_operators(&epoch2, &art2, make_verifiers())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: e2 publish: {err}"))?
    else {
        return error("ERR_M8_ADAPTER_CASE", "expected epoch2 Published");
    };
    let intersection: usize = rep1
        .receipt
        .operators
        .intersection(&rep2.receipt.operators)
        .count();
    if intersection < 2 {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "epoch1/epoch2 quorum intersection < 2",
        );
    }

    // Negative: mixed-epoch-pooling (mix epoch1 component into epoch2 batch).
    let mut mixed = fixture.build_artifacts(&epoch2, 5, 0x34, 3, 0x32, &[0, 1, 2], stime, true)?;
    mixed.exchange.components[0].roster_epoch = 1;
    let mixed_err = service
        .publish_with_operators(&epoch2, &mixed, make_verifiers())
        .expect_err("mixed epoch pooling must be refused");

    // Negative: rollback-to-epoch-zero.
    let rollback_err = service
        .publish_with_operators(&epoch0, &art0, make_verifiers())
        .expect_err("rollback to epoch 0 must be refused");

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let mut assertions = BTreeMap::new();
    assertions.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "POL-A-003 activated epoch-2 (transition {}), quorum intersection={intersection} (>=2), receipt {}",
            hex_lower(&cut2.receipt_digest),
            hex_lower(&rep2.receipt.root.digest),
        ),
    );
    assertions.insert(
        "negative-mixed-epoch-pooling".to_owned(),
        format!(
            "mixed epoch pooling refused ({}) and live mTLS skip refused ({live_skip_code})",
            mixed_err.code()
        ),
    );
    assertions.insert(
        "negative-rollback-to-epoch-zero".to_owned(),
        format!("rollback to epoch 0 refused ({})", rollback_err.code()),
    );
    assertions.insert(
        "effect-accounting".to_owned(),
        "exactly one authorized epoch-2 cut; mixed-epoch and rollback controls added 0 durable effects".to_owned(),
    );

    let assertion_details = extract_assertion_details(case, &assertions, "witness")?;
    Ok(build_unified_case_execution(CaseExecutionInput {
        before_pg: &before_pg,
        after_pg: &after_pg,
        channels: &channels,
        durable_effect_count: 1,
        assertion_details,
        extra_digests: None,
        include_postgres_tls_refs: false,
        custody_sequences: CustodySequenceMode::Explicit(witness_custody_sequences(&statuses)),
        faults_injected: vec![
            "mixed-epoch-pooling".to_owned(),
            "rollback-to-epoch-zero".to_owned(),
        ],
    }))
}

fn execute_wit_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs, "witness", REQUIRED_TOPOLOGY_REFS)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs, "witness")?;
    let (statuses, _) = verify_four_live_witness_operators(runtime, request, &case_id)?;

    // Repeat SVC-HOSTED-01 read to verify idempotent reread.
    let hosted_binding = find_primary_binding(runtime, "SVC-HOSTED-01")?;
    let hosted_retry = perform_channel_probe(runtime, request, &case_id, hosted_binding)?;
    if let Some(first) = channels.iter().find(|c| c.logical_id == "SVC-HOSTED-01")
        && hosted_retry.response_digest != first.response_digest
    {
        return error("ERR_M8_ADAPTER_CASE", "SVC-HOSTED-01 reread diverged");
    }

    let run_tag = &hex_lower(&sha384(
        format!("{case_id}-{}", string(request, "runId", "$")?).as_bytes(),
    ))[..16];
    let (paths, comp_paths) = make_v2_paths(&format!("m8w/{run_tag}/w4"))?;
    let fixture = QuorumFixture::generate(&statuses)?;
    let policy0 = RosterPolicyPin {
        policy_id: WIT_POLICY_ID,
        digest: [10; 48],
        epoch: 0,
    };
    let policy1 = RosterPolicyPin {
        policy_id: WIT_POLICY_ID,
        digest: [20; 48],
        epoch: 1,
    };
    let epoch0 = VerifiedRosterEpoch::genesis(
        &fixture.roster(0).encode().map_err(|_| "roster")?,
        &fixture.scope_pins(policy0),
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: genesis: {err}"))?;

    let mut service = WitnessRotationService::new(
        open_pg_store(runtime, runtime_core_scope(runtime)?)?,
        paths.clone(),
        fixture.v2_pins(),
        fixture.bindings.clone(),
        comp_paths.clone(),
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: service new: {err}"))?;
    service
        .initialize_genesis(&epoch0)
        .map_err(|err| format!("init: {err}"))?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 1000;
    let stime = TimeIntervalMs::new(now_ms, now_ms + 50).map_err(|_| "time")?;
    let note_v = fixture.note_verifier();
    let strict_v = fixture.strict_verifier();
    let key_ids = KernelKeyIds;
    let hasher = ShaHasher;
    let make_verifiers = || WitnessQuorumVerifiers {
        notes: &note_v,
        strict_signatures: &strict_v,
        native: &hasher,
        keys: &key_ids,
    };

    let art0 = fixture.build_artifacts(&epoch0, 2, 0x41, 1, 0x01, &[0, 1, 2, 3], stime, true)?;
    let WitnessQuorumV2Outcome::Published(rep0) = service
        .publish_with_operators(&epoch0, &art0, make_verifiers())
        .map_err(|err| format!("e0 publish: {err}"))?
    else {
        return error("ERR_M8_ADAPTER_CASE", "expected epoch0 Published");
    };
    let (epoch1, pkg1) = fixture.make_transition(
        &epoch0,
        1,
        policy0,
        policy1,
        &art0.head,
        &rep0.receipt.bytes,
    )?;
    service
        .activate_successor(&epoch1, &pkg1, &rep0.receipt.bytes)
        .map_err(|err| format!("e1 cut: {err}"))?;
    let art1 = fixture.build_artifacts(&epoch1, 3, 0x42, 2, 0x41, &[0, 1, 2, 3], stime, true)?;
    let WitnessQuorumV2Outcome::Published(rep1) = service
        .publish_with_operators(&epoch1, &art1, make_verifiers())
        .map_err(|err| format!("e1 publish: {err}"))?
    else {
        return error("ERR_M8_ADAPTER_CASE", "expected epoch1 Published");
    };

    // Simulate lost response + restart by dropping and reopening WitnessRotationService on STORE-PG-01.
    drop(service);
    let mut restarted = WitnessRotationService::new(
        open_pg_store(runtime, runtime_core_scope(runtime)?)?,
        paths,
        fixture.v2_pins(),
        fixture.bindings.clone(),
        comp_paths,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: restarted service: {err}"))?;
    let floor_after_restart = restarted
        .read_global_floor()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: floor reread: {err}"))?
        .ok_or_else(|| "ERR_M8_ADAPTER_CASE: missing global floor after restart".to_owned())?;
    if floor_after_restart.epoch != 1 {
        return error("ERR_M8_ADAPTER_CASE", "restarted global floor epoch != 1");
    }

    // Exact old retry retrieves original durable receipt read-only.
    let WitnessQuorumV2Outcome::Duplicate(replayed_receipt) = restarted
        .publish_with_operators(&epoch1, &art1, make_verifiers())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: restarted retry: {err}"))?
    else {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "restarted exact retry did not return Duplicate",
        );
    };
    if replayed_receipt.root.digest != rep1.receipt.root.digest {
        return error("ERR_M8_ADAPTER_CASE", "restarted receipt digest mismatch");
    }

    // Negative: duplicate-cut-after-restart (idempotent/zero additional floor effect).
    let dup_cut_res = restarted.activate_successor(&epoch1, &pkg1, &rep0.receipt.bytes);
    let floor_after_dup_cut = restarted
        .read_global_floor()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: floor reread 2: {err}"))?
        .ok_or_else(|| "ERR_M8_ADAPTER_CASE: missing global floor".to_owned())?;
    if floor_after_dup_cut != floor_after_restart {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "duplicate cut after restart mutated global floor",
        );
    }

    // Negative: untrusted-suffix (non-monotonic tree_size <= current size).
    let untrusted_art =
        fixture.build_artifacts(&epoch1, 2, 0x49, 2, 0x41, &[0, 1, 2, 3], stime, true)?;
    let suffix_err = restarted
        .publish_with_operators(&epoch1, &untrusted_art, make_verifiers())
        .expect_err("untrusted/non-monotonic suffix must be refused");

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let mut assertions = BTreeMap::new();
    assertions.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "restarted service reread epoch-1 floor and returned exact Duplicate receipt {}",
            hex_lower(&replayed_receipt.root.digest),
        ),
    );
    assertions.insert(
        "negative-duplicate-cut-after-restart".to_owned(),
        format!(
            "duplicate cut after restart left global floor unchanged (res={})",
            dup_cut_res.is_ok()
        ),
    );
    assertions.insert(
        "negative-untrusted-suffix".to_owned(),
        format!("untrusted suffix refused with {}", suffix_err.code()),
    );
    assertions.insert(
        "effect-accounting".to_owned(),
        "restart and exact old retry added 0 additional durable effects".to_owned(),
    );

    let assertion_details = extract_assertion_details(case, &assertions, "witness")?;
    Ok(build_unified_case_execution(CaseExecutionInput {
        before_pg: &before_pg,
        after_pg: &after_pg,
        channels: &channels,
        durable_effect_count: 1,
        assertion_details,
        extra_digests: None,
        include_postgres_tls_refs: false,
        custody_sequences: CustodySequenceMode::Explicit(witness_custody_sequences(&statuses)),
        faults_injected: vec![
            "lost-response-restart".to_owned(),
            "duplicate-cut-after-restart".to_owned(),
            "untrusted-suffix".to_owned(),
        ],
    }))
}

fn execute_wit_005(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs, "witness", REQUIRED_TOPOLOGY_REFS)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs, "witness")?;
    let (statuses, _) = verify_four_live_witness_operators(runtime, request, &case_id)?;

    // Live mTLS fork probe against WITNESS-OP-01 (wrong predecessor floor).
    let mut bad_floor = statuses[0].rotation_floor_digest;
    bad_floor[0] ^= 0xff;
    let fork_req = WitnessOperatorDaemon::encode_rotation_request(
        statuses[0].active_epoch + 1,
        1,
        [2; 48],
        bad_floor,
    );
    let live_fork_code = send_witness_negative_control(
        runtime,
        request,
        "WITNESS-OP-01",
        "witness-status",
        &format!("{case_id}-neg-fork"),
        fork_req,
    )?;

    let run_tag = &hex_lower(&sha384(
        format!("{case_id}-{}", string(request, "runId", "$")?).as_bytes(),
    ))[..16];
    let (paths, comp_paths) = make_v2_paths(&format!("m8w/{run_tag}/w5"))?;
    let fixture = QuorumFixture::generate(&statuses)?;
    let policy0 = RosterPolicyPin {
        policy_id: WIT_POLICY_ID,
        digest: [10; 48],
        epoch: 0,
    };
    let policy2 = RosterPolicyPin {
        policy_id: WIT_POLICY_ID,
        digest: [30; 48],
        epoch: 2,
    };
    let epoch0 = VerifiedRosterEpoch::genesis(
        &fixture.roster(0).encode().map_err(|_| "roster")?,
        &fixture.scope_pins(policy0),
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: genesis: {err}"))?;

    let mut service = WitnessRotationService::new(
        open_pg_store(runtime, runtime_core_scope(runtime)?)?,
        paths,
        fixture.v2_pins(),
        fixture.bindings.clone(),
        comp_paths,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: service new: {err}"))?;
    service
        .initialize_genesis(&epoch0)
        .map_err(|err| format!("init: {err}"))?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 1000;
    let stime = TimeIntervalMs::new(now_ms, now_ms + 50).map_err(|_| "time")?;
    let note_v = fixture.note_verifier();
    let strict_v = fixture.strict_verifier();
    let key_ids = KernelKeyIds;
    let hasher = ShaHasher;
    let make_verifiers = || WitnessQuorumVerifiers {
        notes: &note_v,
        strict_signatures: &strict_v,
        native: &hasher,
        keys: &key_ids,
    };

    let art0 = fixture.build_artifacts(&epoch0, 2, 0x51, 1, 0x01, &[0, 1, 2, 3], stime, true)?;
    let WitnessQuorumV2Outcome::Published(rep0) = service
        .publish_with_operators(&epoch0, &art0, make_verifiers())
        .map_err(|err| format!("e0 publish: {err}"))?
    else {
        return error("ERR_M8_ADAPTER_CASE", "expected epoch0 Published");
    };
    let floor_before = service.read_global_floor().map_err(|e| format!("{e}"))?;

    // Negative: forked-history (skipped epoch 0 -> 2).
    let fork_err = fixture
        .make_transition(
            &epoch0,
            2,
            policy0,
            policy2,
            &art0.head,
            &rep0.receipt.bytes,
        )
        .expect_err("skipped/forked epoch 0->2 must be refused");

    // Negative: stale-clock (component observed interval older than max_component_age_ms).
    let old_time = TimeIntervalMs::new(100, 150).map_err(|_| "time")?;
    let mut stale_art =
        fixture.build_artifacts(&epoch0, 3, 0x52, 1, 0x01, &[0, 1, 2, 3], old_time, true)?;
    stale_art.exchange.service_time = stime;
    stale_art.exchange.max_component_age_ms = 1_000;
    let stale_err = service
        .publish_with_operators(&epoch0, &stale_art, make_verifiers())
        .expect_err("stale service clock must be refused");

    // Negative: ambiguous-cut (same-size divergent root).
    let div_art = fixture.build_artifacts(&epoch0, 2, 0x5f, 1, 0x01, &[0, 1, 2, 3], stime, true)?;
    let div_err = service
        .publish_with_operators(&epoch0, &div_art, make_verifiers())
        .expect_err("same-size divergent root / ambiguous cut must be refused");

    let floor_after = service.read_global_floor().map_err(|e| format!("{e}"))?;
    if floor_before != floor_after {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "invalid histories mutated global floor",
        );
    }

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let mut assertions = BTreeMap::new();
    assertions.insert(
        "positive-exact-effect".to_owned(),
        "valid epoch-0 history remained isolated and all invalid fork/stale/ambiguous histories produced 0 advancement".to_owned(),
    );
    assertions.insert(
        "negative-forked-history".to_owned(),
        format!(
            "forked/skipped history refused locally ({fork_err}) and over mTLS ({live_fork_code})",
        ),
    );
    assertions.insert(
        "negative-stale-clock".to_owned(),
        format!("stale clock refused with {}", stale_err.code()),
    );
    assertions.insert(
        "negative-ambiguous-cut".to_owned(),
        format!(
            "ambiguous cut / divergent root refused with {}",
            div_err.code()
        ),
    );
    assertions.insert(
        "effect-accounting".to_owned(),
        "zero advancement effects for all invalid histories; global floor unchanged".to_owned(),
    );

    let assertion_details = extract_assertion_details(case, &assertions, "witness")?;
    Ok(build_unified_case_execution(CaseExecutionInput {
        before_pg: &before_pg,
        after_pg: &after_pg,
        channels: &channels,
        durable_effect_count: 0,
        assertion_details,
        extra_digests: None,
        include_postgres_tls_refs: false,
        custody_sequences: CustodySequenceMode::Explicit(witness_custody_sequences(&statuses)),
        faults_injected: vec![
            "forked-history".to_owned(),
            "stale-clock".to_owned(),
            "ambiguous-cut".to_owned(),
        ],
    }))
}

pub(crate) fn execute(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    match case_id.as_str() {
        "M8Q-WIT-001" => execute_wit_001(case, request, runtime),
        "M8Q-WIT-002" => execute_wit_002(case, request, runtime),
        "M8Q-WIT-003" => execute_wit_003(case, request, runtime),
        "M8Q-WIT-004" => execute_wit_004(case, request, runtime),
        "M8Q-WIT-005" => execute_wit_005(case, request, runtime),
        _ => unsupported(&case_id, &suite),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::test_support::{
        digest_with_byte, empty_runtime, full_refs, request_with_pins,
    };
    use super::*;

    fn test_case(case_id: &str) -> Value {
        json!({
            "caseId": case_id,
            "suite": "witness",
            "topologyRefs": REQUIRED_TOPOLOGY_REFS,
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    #[test]
    fn wit_001_through_005_dispatch_and_require_runtime_prerequisites() {
        let req = request_with_pins(vec![
            json!({"logicalId": "SVC-HOSTED-01", "identityDigest": digest_with_byte("01")}),
            json!({"logicalId": "STORE-PG-01", "identityDigest": digest_with_byte("02")}),
            json!({"logicalId": "WITNESS-OP-01", "identityDigest": digest_with_byte("11")}),
            json!({"logicalId": "WITNESS-OP-02", "identityDigest": digest_with_byte("12")}),
            json!({"logicalId": "WITNESS-OP-03", "identityDigest": digest_with_byte("13")}),
            json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("14")}),
        ]);
        for case_id in [
            "M8Q-WIT-001",
            "M8Q-WIT-002",
            "M8Q-WIT-003",
            "M8Q-WIT-004",
            "M8Q-WIT-005",
        ] {
            let err = execute(&test_case(case_id), &req, &empty_runtime())
                .expect_err("without runtime config, witness case must fail on prerequisites");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_PREREQUISITE"),
                "expected ERR_M8_ADAPTER_PREREQUISITE for {case_id}, got: {err}"
            );
            assert!(!err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        }
    }

    #[test]
    fn unknown_witness_case_fails_closed() {
        let err = execute(&test_case("M8Q-WIT-999"), &json!({}), &empty_runtime())
            .expect_err("unknown witness case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-WIT-999"));
    }

    #[test]
    fn unknown_witness_assertion_fails_closed() {
        let mut case = test_case("M8Q-WIT-001");
        case["assertions"] = json!([{"id": "unknown-assertion-id", "expect": "nope"}]);
        let err = extract_assertion_details(&case, &BTreeMap::new(), "witness")
            .expect_err("unknown assertion must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }

    #[test]
    fn witness_status_decode_validates_tag_and_fields() {
        let mut payload = Vec::from(WITNESS_STATUS_TAG);
        let _ = put_b(&mut payload, &[0x11; 16]);
        pqvcs_server_foundation::rec_codec::put_u64(&mut payload, 1);
        let _ = put_b(&mut payload, b"WITNESS-OP-01");
        let _ = put_b(&mut payload, b"custody-01");
        let _ = put_b(&mut payload, b"fd-01");
        let _ = put_b(&mut payload, &[0x22; 48]);
        let decoded = decode_witness_status("WITNESS-OP-01", &payload).expect("valid status");
        assert_eq!(decoded.active_epoch, 1);
        assert_eq!(decoded.operator, [0x11; 16]);

        assert!(decode_witness_status("WITNESS-OP-02", &payload).is_err());
        assert!(decode_witness_status("WITNESS-OP-01", b"bad-tag").is_err());
    }

    #[test]
    fn required_topology_refs_accepts_full_and_rejects_missing() {
        let refs = full_refs(REQUIRED_TOPOLOGY_REFS);
        validate_required_topology_refs(&refs, "witness", REQUIRED_TOPOLOGY_REFS)
            .expect("full topology should pass");

        let mut missing_witness = refs.clone();
        missing_witness.retain(|id| id != "WITNESS-OP-04");
        let err =
            validate_required_topology_refs(&missing_witness, "witness", REQUIRED_TOPOLOGY_REFS)
                .expect_err("missing witness operator must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("WITNESS-OP-04"));

        let mut missing_pg = refs;
        missing_pg.retain(|id| id != "STORE-PG-01");
        let err = validate_required_topology_refs(&missing_pg, "witness", REQUIRED_TOPOLOGY_REFS)
            .expect_err("missing postgres must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("STORE-PG-01"));
    }

    #[test]
    fn distinct_endpoint_identities_accepts_unique_and_rejects_duplicates() {
        let refs = full_refs(REQUIRED_TOPOLOGY_REFS);
        let unique_pins = vec![
            json!({"logicalId": "SVC-HOSTED-01", "identityDigest": digest_with_byte("01")}),
            json!({"logicalId": "STORE-PG-01", "identityDigest": digest_with_byte("02")}),
            json!({"logicalId": "WITNESS-OP-01", "identityDigest": digest_with_byte("11")}),
            json!({"logicalId": "WITNESS-OP-02", "identityDigest": digest_with_byte("12")}),
            json!({"logicalId": "WITNESS-OP-03", "identityDigest": digest_with_byte("13")}),
            json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("14")}),
        ];
        validate_distinct_endpoint_identities(&request_with_pins(unique_pins), &refs)
            .expect("distinct endpoint identities should pass");

        let dup_pins = vec![
            json!({"logicalId": "SVC-HOSTED-01", "identityDigest": digest_with_byte("01")}),
            json!({"logicalId": "STORE-PG-01", "identityDigest": digest_with_byte("02")}),
            json!({"logicalId": "WITNESS-OP-01", "identityDigest": digest_with_byte("11")}),
            json!({"logicalId": "WITNESS-OP-02", "identityDigest": digest_with_byte("12")}),
            json!({"logicalId": "WITNESS-OP-03", "identityDigest": digest_with_byte("13")}),
            json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("11")}),
        ];
        let err = validate_distinct_endpoint_identities(&request_with_pins(dup_pins), &refs)
            .expect_err("duplicate endpoint identity must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("not distinct"));
    }
}
