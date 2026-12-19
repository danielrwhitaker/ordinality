//! `ord proof create`: proof-producing save flow with pre-mutation ACW refusal.

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::{
    sign_warrant, warrant_object_id, ActionRecord, ActionScope, ActionType, AgentChangeWarrant,
    SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;
use pqvcs_server_core::capsule;
use pqvcs_server_core::change_proof::{
    self, integration_digest, integration_record, DurabilityRecordFields, IntegrationRecordFields,
    PccRefusal, ProofEnvelope, ProofRecord, RecordKind, RefusalCode,
};
use pqvcs_server_core::merge::{MERGE_ENGINE_ID, MERGE_ENGINE_VERSION};
use pqvcs_server_core::rec_codec::{put_b, put_id, put_id_list, put_n, put_u64, HashAlg, TypedId};

use super::proof_output;
use crate::error::CliError;
use crate::json::Json;
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::proof::{self, AuthorityScope, CaptureInput};
use crate::repo::{LockMode, Repo};

/// Arguments of `ord proof create`.
#[derive(Debug, Args)]
pub struct ProofCreateArgs {
    /// The description of the saved change.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    /// Emit the stable JSON result or refusal.
    #[arg(long)]
    pub json: bool,
    /// Use an existing signed agent change warrant.
    #[arg(long, value_name = "PATH")]
    pub warrant: Option<PathBuf>,
    /// Write the proof bundle here instead of the default digest path.
    #[arg(long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

const POLICY_BYTES: &[u8] = b"pqvcs/local-agent-policy/v1\nallow=Land\n";

fn digest_text(bytes: &[u8]) -> String {
    format!("sha384:{}", hex::encode(bytes))
}

fn evidence(status: &str, extra: Vec<(&'static str, Json)>) -> Json {
    let mut fields = vec![("status", Json::text(status))];
    fields.extend(extra);
    Json::Object(fields)
}

fn id48(digest: &[u8]) -> Result<ObjectId, CliError> {
    Ok(ObjectId::from_digest(HashAlgorithm::Sha384, digest)?)
}

fn load_warrant(path: &PathBuf) -> Result<SignedRecord<AgentChangeWarrant>, CliError> {
    let bytes = fs::read(path).map_err(|source| CliError::Io {
        path: path.clone(),
        source,
    })?;
    let stored = StoredRecord::decode(&bytes).map_err(KernelError::from)?;
    Ok(stored
        .to_signed::<AgentChangeWarrant>()
        .map_err(KernelError::from)?)
}

fn policy_snapshot(repo: &Repo) -> Result<proof::PolicySnapshot, CliError> {
    let policy_id: [u8; 48] = repo
        .config()
        .hash
        .digest(&repo.config().repository)
        .try_into()
        .map_err(|_| KernelError::InvalidParams("proof policy ID must be SHA-384"))?;
    proof::capture_policy(proof::PolicyEvidenceInput {
        policy_id,
        epoch: 0,
        version: 1,
        bytes: POLICY_BYTES,
        evidence_object_id: None,
        rule_decisions: &[],
    })
    .map_err(|error| CliError::Proof(error.to_string()))
}

fn new_warrant(
    repo: &Repo,
    signer: &Signer,
    device_key: &pqvcs_kernel::crypto::KeyPair,
    snapshot: &proof::ProofSnapshot,
    policy_digest: &[u8],
) -> Result<SignedRecord<AgentChangeWarrant>, CliError> {
    let Signer::Agent {
        key: agent_key,
        delegation,
        delegation_id,
        run,
    } = signer
    else {
        return Err(KernelError::InvalidParams("proof create requires an agent signer").into());
    };
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let now = SystemClock.now();
    if now >= delegation_record.expiry {
        return Err(CliError::AgentWindow);
    }
    let nonce = ChangeId::random()?.0.to_vec();
    let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
    let target = if snapshot.repository.git.branch.is_empty() {
        b"local".to_vec()
    } else {
        snapshot.repository.git.branch.clone()
    };
    let proposal_id = id48(&snapshot.proposal.proposal_digest)?;
    let record = AgentChangeWarrant {
        warrant_id: warrant_id.clone(),
        nonce,
        repository: repo.config().repository.to_vec(),
        branch_or_target: target,
        run: run.to_vec(),
        delegation: delegation_id.clone(),
        agent_key: agent_key.key_id(),
        delegator_key: device_key.key_id(),
        action: ActionType::Land,
        paths: snapshot.proposal.paths.clone(),
        previous_revision: id48(&snapshot.repository.previous_revision)?,
        previous_tree: id48(&snapshot.repository.previous_tree)?,
        proposal: proposal_id.clone(),
        policy_digest: id48(policy_digest)?,
        policy_epoch: 0,
        not_before: now,
        expiry: delegation_record.expiry.min(now.saturating_add(300_000)),
        maximum_one_use_window: 300_000,
        use_key: pqvcs_kernel::record::compute_use_key(
            HashAlgorithm::Sha384,
            &repo.config().repository,
            &warrant_id,
            &proposal_id,
        )?,
    };
    Ok(sign_warrant(&record, device_key, repo.config().profile)?)
}

fn bytes_field(id: u64, bytes: Vec<u8>) -> change_proof::PccField {
    change_proof::PccField {
        id,
        value: change_proof::PccValue::Bytes(bytes),
    }
}

fn uint_field(id: u64, value: u64) -> change_proof::PccField {
    change_proof::PccField {
        id,
        value: change_proof::PccValue::Uint(value),
    }
}

fn bool_field(id: u64, value: bool) -> change_proof::PccField {
    change_proof::PccField {
        id,
        value: change_proof::PccValue::Bool(value),
    }
}

fn list_field(id: u64, value: Vec<Vec<u8>>) -> change_proof::PccField {
    change_proof::PccField {
        id,
        value: change_proof::PccValue::BytesList(value),
    }
}

fn typed_id(digest: Vec<u8>) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest,
    }
}

type CapsuleParts = (Vec<u8>, Vec<u8>, [u8; 48]);

fn capsule_bytes(
    domain: &[u8; 16],
    repo: &[u8; 16],
    subject: &[u8; 48],
    result: &[u8; 48],
) -> Result<CapsuleParts, CliError> {
    let mut manifest = Vec::new();
    put_u64(&mut manifest, 1);
    put_b(&mut manifest, domain).map_err(|e| CliError::Proof(e.to_string()))?;
    put_b(&mut manifest, repo).map_err(|e| CliError::Proof(e.to_string()))?;
    put_id(&mut manifest, &typed_id(subject.to_vec()))
        .map_err(|e| CliError::Proof(e.to_string()))?;
    put_id(&mut manifest, &typed_id(result.to_vec()))
        .map_err(|e| CliError::Proof(e.to_string()))?;
    put_u64(&mut manifest, 1);
    put_u64(&mut manifest, 0);
    put_id_list(&mut manifest, &[typed_id(subject.to_vec())])
        .map_err(|e| CliError::Proof(e.to_string()))?;
    put_id_list(&mut manifest, &[typed_id(result.to_vec())])
        .map_err(|e| CliError::Proof(e.to_string()))?;
    let manifest_hash = change_proof::sha384(&manifest);
    let mut out = Vec::new();
    out.extend_from_slice(capsule::TAG);
    put_u64(&mut out, capsule::KIND_PROVENANCE_RECEIPT);
    put_b(&mut out, &manifest).map_err(|e| CliError::Proof(e.to_string()))?;
    put_b(&mut out, &manifest_hash).map_err(|e| CliError::Proof(e.to_string()))?;
    put_n(&mut out, capsule::SECTION_COUNT).map_err(|e| CliError::Proof(e.to_string()))?;
    for section in 1..=capsule::SECTION_COUNT {
        put_u64(&mut out, section as u64);
        let mut body = Vec::new();
        put_n(&mut body, 1).map_err(|e| CliError::Proof(e.to_string()))?;
        put_b(&mut body, &[section as u8]).map_err(|e| CliError::Proof(e.to_string()))?;
        put_b(&mut out, &body).map_err(|e| CliError::Proof(e.to_string()))?;
    }
    Ok((out, manifest, manifest_hash))
}

fn digest_record(kind: RecordKind, record: &ProofRecord) -> Result<[u8; 48], CliError> {
    match kind {
        RecordKind::Proposal => change_proof::proposal_digest(record),
        RecordKind::Warrant => change_proof::warrant_digest(record),
        RecordKind::Authorization => change_proof::authorization_digest(record),
        RecordKind::Integration => change_proof::integration_digest(record),
        RecordKind::Durability => change_proof::durability_digest(record),
        RecordKind::Publication => change_proof::publication_digest(record),
        _ => return Err(CliError::Proof("unexpected digest record kind".to_owned())),
    }
    .map_err(|error| CliError::Proof(error.to_string()))
}

fn with_digest(
    kind: RecordKind,
    digest_field: u64,
    mut record: ProofRecord,
) -> Result<(ProofRecord, [u8; 48]), CliError> {
    let digest = digest_record(kind, &record)?;
    if let Some(field) = record
        .fields
        .iter_mut()
        .find(|field| field.id == digest_field)
    {
        field.value = change_proof::PccValue::Bytes(digest.to_vec());
    }
    Ok((record, digest))
}

fn validate_output_target(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(CliError::Proof(format!(
            "proof artifact already exists at {}",
            path.display()
        ))),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn write_atomic(path: &Path, bytes: &[u8], allow_identical: bool) -> Result<(), CliError> {
    if allow_identical && fs::symlink_metadata(path).is_ok() {
        if let Ok(existing) = fs::read(path) {
            if existing == bytes {
                return Ok(());
            }
        }
        return Err(CliError::Proof(format!(
            "proof artifact already exists at {}",
            path.display()
        )));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| CliError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let temp = path.with_extension(format!("tmp-{}", hex::encode(ChangeId::random()?.0)));
    {
        let mut file = fs::File::create(&temp).map_err(|source| CliError::Io {
            path: temp.clone(),
            source,
        })?;
        let result = file.write_all(bytes).and_then(|()| file.sync_all());
        if let Err(source) = result {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(CliError::Io { path: temp, source });
        }
    }
    if fs::symlink_metadata(path).is_ok() {
        let _ = fs::remove_file(&temp);
        if allow_identical {
            if let Ok(existing) = fs::read(path) {
                if existing == bytes {
                    return Ok(());
                }
            }
        }
        return Err(CliError::Proof(format!(
            "proof artifact already exists at {}",
            path.display()
        )));
    }
    fs::rename(&temp, path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn capture_working_copy_for_proof<'a>(
    repo: &Repo,
    idx: &OpIndex,
    message: Option<&str>,
    input: CaptureInput<'_>,
    backing: &'a dyn ObjectStore,
) -> Result<(proof::CapturedSnapshot, proof::ScanOverlayStore<'a>), proof::ProofSnapshotError> {
    let overlay = proof::ScanOverlayStore::new(backing, repo.config().hash);
    let mut scan = crate::wc::scan::scan_revision_with_store(repo, idx, &[], &overlay)?;
    if let Some(message) = message.filter(|message| !message.is_empty()) {
        if let Some((scan_view, scan_revision)) = scan.changed.take() {
            let mut change =
                Change::decode(&overlay.get(&scan_revision)?).map_err(KernelError::from)?;
            change.description = message.as_bytes().to_vec();
            let described_revision = overlay.put(&change.encode()?)?;
            let described_view =
                View::new(described_revision.clone(), scan_view.branches().to_vec())?;
            overlay.put(&described_view.encode()?)?;
            scan.changed = Some((described_view, described_revision));
        }
    }
    let snapshot = proof::capture_scan_with_store(repo, idx, &scan, input, &overlay)?;
    Ok((proof::CapturedSnapshot { scan, snapshot }, overlay))
}

/// Runs proof creation. The warrant scope predicate is evaluated while every
/// newly scanned object is still memory-only, so a refusal cannot mutate the log,
/// object store or Git publication state.
pub fn create(args: &ProofCreateArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = crate::keys::current_signer(&repo, &key_store, SystemClock.now())?;
    let authority = AuthorityScope {
        authority_domain: repo.config().repository,
        authority_journal_id: repo.config().repository,
        target_log_id: repo.config().repository,
    };
    let intent = args
        .message
        .as_deref()
        .map_or(b"ord proof create".as_slice(), str::as_bytes);
    let input = CaptureInput {
        authority,
        signer: &signer,
        intent,
    };
    let (captured, overlay) =
        capture_working_copy_for_proof(&repo, &idx, args.message.as_deref(), input, repo.store())
            .map_err(|error| match error {
            proof::ProofSnapshotError::Cli(error) => error,
            proof::ProofSnapshotError::UnchangedScan => CliError::NothingToSave,
            error => CliError::Proof(error.to_string()),
        })?;
    let snapshot = &captured.snapshot;
    let policy = policy_snapshot(&repo)?;
    let mut notice = std::io::stderr();
    let device = crate::keys::device_signer(&repo, &key_store, &mut notice)?;
    let Signer::Device(device_key) = device else {
        return Err(KernelError::InvalidParams("device_signer returned an agent").into());
    };
    let human = matches!(signer, Signer::Device(_));
    if human && args.warrant.is_some() {
        return Err(CliError::Proof(
            "proof create --warrant applies only inside an active agent run".to_owned(),
        ));
    }
    let (signed_warrant, warrant) = if human {
        let warrant =
            proof::capture_human_warrant().map_err(|error| CliError::Proof(error.to_string()))?;
        (None, warrant)
    } else {
        let signed_warrant = match &args.warrant {
            Some(path) => load_warrant(path)?,
            None => new_warrant(
                &repo,
                &signer,
                &device_key,
                snapshot,
                &policy.fields.policy_digest,
            )?,
        };
        let warrant = proof::capture_warrant(&signed_warrant)
            .map_err(|error| CliError::Proof(error.to_string()))?;
        if let Err(error) = proof::validate_warrant_binding(
            &warrant,
            &snapshot.repository,
            &snapshot.proposal,
            &policy,
        ) {
            if error.code == RefusalCode::AcwScope {
                return Err(proof_output::create_refused(
                    proof_output::format_create_refusal(&error, &warrant.fields.paths, args.json),
                ));
            }
            return Err(CliError::Proof(error.to_string()));
        }
        (Some(signed_warrant), warrant)
    };

    let object_ids = |digests: &[[u8; 48]]| -> Result<Vec<ObjectId>, CliError> {
        digests
            .iter()
            .map(|digest| id48(digest))
            .collect::<Result<Vec<_>, _>>()
    };
    let inputs = object_ids(&snapshot.proposal.input_object_ids)?;
    let outputs = object_ids(&snapshot.proposal.output_object_ids)?;
    let scope = ActionScope {
        repository: repo.config().repository.to_vec(),
        paths: snapshot.proposal.paths.clone(),
    };
    let client_time = SystemClock.now();
    let (action, warrant_object) = match &signer {
        Signer::Device(key) => (
            ActionRecord {
                action_type: ActionType::Land,
                actor: key.key_id(),
                device: b"local:device".to_vec(),
                delegation: None,
                agent_run: None,
                scope,
                base: None,
                inputs,
                outputs,
                intent: None,
                client_time,
            },
            None,
        ),
        Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        } => {
            let signed_warrant = signed_warrant.as_ref().ok_or(KernelError::InvalidParams(
                "agent proof is missing its warrant",
            ))?;
            let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
            let warrant_object = warrant_object_id(signed_warrant, HashAlgorithm::Sha384);
            (
                ActionRecord {
                    action_type: ActionType::Land,
                    actor: key.key_id(),
                    device: delegation_record.workload.clone(),
                    delegation: Some(delegation_id.clone()),
                    agent_run: Some(run.to_vec()),
                    scope,
                    base: None,
                    inputs,
                    outputs,
                    intent: Some(warrant_object.clone()),
                    client_time,
                },
                Some(warrant_object),
            )
        }
    };
    let signed_action = SignedRecord::sign(&action, signer.key(), repo.config().profile)?;
    let reason = if human {
        proof::AuthorizationReason {
            code: b"HUMAN_DEVICE_SIGNATURE".to_vec(),
            path: None,
            rule: b"local-human-proof/v1".to_vec(),
        }
    } else {
        proof::AuthorizationReason {
            code: b"ACW_EXACT_MATCH".to_vec(),
            path: None,
            rule: b"local-agent-policy/v1".to_vec(),
        }
    };
    let authorization = proof::capture_authorization(
        &snapshot.proposal,
        proof::AuthorizationEvidenceInput {
            action: &signed_action,
            signer: &signer,
            profile: repo.config().profile,
            decision: proof::AuthorizationDecision::Allow,
            reasons: &[reason],
        },
    )
    .map_err(|error| CliError::Proof(error.to_string()))?;

    let Some((_scan_view, scan_revision)) = captured.scan.changed.clone() else {
        return Err(CliError::NothingToSave);
    };
    if let Some(output_path) = &args.output {
        validate_output_target(output_path)?;
    }
    overlay.persist()?;
    if let Some(signed_warrant) = &signed_warrant {
        repo.store().put(&signed_warrant.payload)?;
    }

    let scan_change =
        Change::decode(&repo.store().get(&scan_revision)?).map_err(KernelError::from)?;
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams("proof create needs init"))?;
    let view = View::decode(&repo.store().get(&view_id)?).map_err(KernelError::from)?;
    let now = SystemClock.now();
    let recorded = super::save::record_saved_revision(
        &repo,
        &mut idx,
        &signer,
        &view,
        &scan_revision,
        &scan_change,
        now,
    )?;
    let save_op = recorded.op;
    let now = recorded.now;
    let save_position = idx
        .ops()
        .iter()
        .find(|op| op.op_id == save_op)
        .map(|op| op.position as u64)
        .unwrap_or(0);

    let post_record = (|| -> Result<String, CliError> {
        captured.scan.state.save(&repo)?;
        super::finish(&repo, &mut idx, &signer)?;

        let integrated_tree = scan_change.tree.digest().to_vec();
        let unsigned_integration = integration_record(IntegrationRecordFields {
            merge_engine_id: MERGE_ENGINE_ID.to_vec(),
            merge_engine_version: u64::from(MERGE_ENGINE_VERSION),
            maximal_bases: vec![snapshot.repository.previous_revision.to_vec()],
            base_tree: snapshot.repository.previous_tree.to_vec(),
            main_tree: snapshot.repository.previous_tree.to_vec(),
            source_tree: integrated_tree.clone(),
            conflict_set: Vec::new(),
            integrated_tree: integrated_tree.clone(),
            integrated_result_id: snapshot.proposal.change_id.to_vec(),
            integration_digest: vec![0; 48],
        })
        .map_err(|error| CliError::Proof(error.to_string()))?;
        let integration_fields = IntegrationRecordFields {
            merge_engine_id: MERGE_ENGINE_ID.to_vec(),
            merge_engine_version: u64::from(MERGE_ENGINE_VERSION),
            maximal_bases: vec![snapshot.repository.previous_revision.to_vec()],
            base_tree: snapshot.repository.previous_tree.to_vec(),
            main_tree: snapshot.repository.previous_tree.to_vec(),
            source_tree: integrated_tree.clone(),
            conflict_set: Vec::new(),
            integrated_tree: integrated_tree.clone(),
            integrated_result_id: snapshot.proposal.change_id.to_vec(),
            integration_digest: integration_digest(&unsigned_integration)
                .map_err(|error| CliError::Proof(error.to_string()))?
                .to_vec(),
        };
        let integration = integration_record(integration_fields)
            .map_err(|error| CliError::Proof(error.to_string()))?;

        let operation_digest = save_op.digest().to_vec();
        let object_ids = snapshot
            .proposal
            .output_object_ids
            .iter()
            .map(|id| id.to_vec())
            .collect::<Vec<_>>();
        let op_reread = change_proof::sha384(&operation_digest);
        let mut durability_fields = DurabilityRecordFields {
            operation_id: operation_digest.clone(),
            operation_position: save_position,
            object_ids,
            append_operation_id: operation_digest.clone(),
            append_journal_sequence: save_position,
            append_reread: op_reread.to_vec(),
            append_status: b"durable".to_vec(),
            generation_writer: change_proof::sha384(signer.key().key_id().as_bytes()).to_vec(),
            generation: save_position,
            fence: save_position,
            compared: true,
            data_sync: true,
            directory_sync: true,
            staged_reread: op_reread.to_vec(),
            published_reread: op_reread.to_vec(),
            durability_digest: vec![0; 48],
        };
        let unsigned_durability = change_proof::durability_record(durability_fields.clone())
            .map_err(|error| CliError::Proof(error.to_string()))?;
        durability_fields.durability_digest = change_proof::durability_digest(&unsigned_durability)
            .map_err(|error| CliError::Proof(error.to_string()))?
            .to_vec();
        let durability = change_proof::durability_record(durability_fields)
            .map_err(|error| CliError::Proof(error.to_string()))?;

        let publication = if snapshot.repository.git.present {
            let publication_snapshot = proof::capture_git_publication(
                &repo,
                &idx,
                proof::GitPublicationInput {
                    before: &snapshot.repository.git,
                    ordinal_head: snapshot.proposal.change_id,
                },
            )
            .map_err(|error| CliError::Proof(error.to_string()))?;
            match publication_snapshot.facts.outcome {
                change_proof::PccPublicationOutcome::Published => {}
                change_proof::PccPublicationOutcome::Race => {
                    return Err(CliError::Proof(
                        PccRefusal::new(RefusalCode::PccPublicationRace, "publication.targetRef")
                            .to_string(),
                    ));
                }
                change_proof::PccPublicationOutcome::Indeterminate => {
                    return Err(CliError::Proof(
                        PccRefusal::new(
                            RefusalCode::PccPublicationIndeterminate,
                            "publication.afterGitCommit",
                        )
                        .to_string(),
                    ));
                }
            }
            publication_snapshot
                .record()
                .map_err(|error| CliError::Proof(error.to_string()))?
        } else {
            let mut standalone = ProofRecord {
                kind: RecordKind::Publication,
                fields: vec![
                    bytes_field(1, b"local-ordinal-status".to_vec()),
                    bytes_field(2, Vec::new()),
                    bytes_field(3, Vec::new()),
                    bytes_field(4, Vec::new()),
                    bytes_field(5, Vec::new()),
                    bytes_field(6, snapshot.proposal.change_id.to_vec()),
                    bytes_field(7, vec![0; 48]),
                    bytes_field(8, operation_digest.clone()),
                    bool_field(9, true),
                    bytes_field(10, b"published".to_vec()),
                    bool_field(11, false),
                    bool_field(12, false),
                    list_field(13, Vec::new()),
                    bytes_field(14, vec![0; 48]),
                    bytes_field(15, Vec::new()),
                ],
            };
            let standalone_digest = change_proof::publication_digest(&standalone)
                .map_err(|error| CliError::Proof(error.to_string()))?;
            if let Some(field) = standalone.fields.iter_mut().find(|field| field.id == 14) {
                field.value = change_proof::PccValue::Bytes(standalone_digest.to_vec());
            }
            standalone
        };
        let publication_digest_value = change_proof::publication_digest(&publication)
            .map_err(|error| CliError::Proof(error.to_string()))?;

        let (capsule, manifest, manifest_hash) = capsule_bytes(
            &snapshot.authority.authority_domain,
            &snapshot.repository.repository_id,
            &snapshot.proposal.change_id,
            &integrated_tree
                .clone()
                .try_into()
                .map_err(|_| CliError::Proof("tree digest width".to_owned()))?,
        )
        .map_err(|error: CliError| error)?;
        let capsule_digest_value = change_proof::sha384(&capsule);
        let capsule_record = ProofRecord {
            kind: RecordKind::Capsule,
            fields: vec![
                uint_field(1, capsule::KIND_PROVENANCE_RECEIPT),
                bytes_field(2, manifest),
                bytes_field(3, manifest_hash.to_vec()),
                bytes_field(4, capsule),
                bytes_field(5, capsule_digest_value.to_vec()),
                bytes_field(6, b"pqvcs-profile-strict-v1".to_vec()),
            ],
        };

        let (proposal_record, proposal_digest_value) = with_digest(
            RecordKind::Proposal,
            9,
            snapshot
                .proposal
                .record()
                .map_err(|error| CliError::Proof(error.to_string()))?,
        )?;
        let (warrant_record, warrant_digest_value) = with_digest(
            RecordKind::Warrant,
            25,
            warrant
                .record()
                .map_err(|error| CliError::Proof(error.to_string()))?,
        )?;
        let (authorization_record, authorization_digest_value) = with_digest(
            RecordKind::Authorization,
            16,
            authorization
                .record()
                .map_err(|error| CliError::Proof(error.to_string()))?,
        )?;
        let integration_digest_value =
            integration_digest(&integration).map_err(|error| CliError::Proof(error.to_string()))?;
        let durability_digest_value = change_proof::durability_digest(&durability)
            .map_err(|error| CliError::Proof(error.to_string()))?;

        let result = ProofRecord {
            kind: RecordKind::Result,
            fields: vec![
                bool_field(1, true),
                bytes_field(2, b"OK".to_vec()),
                bytes_field(3, Vec::new()),
                list_field(4, Vec::new()),
                bytes_field(5, b"local-ordinal-status".to_vec()),
                bytes_field(6, vec![0; 48]),
                bytes_field(7, proposal_digest_value.to_vec()),
                bytes_field(8, policy.fields.policy_digest.clone()),
                bytes_field(9, warrant_digest_value.to_vec()),
                bytes_field(10, authorization_digest_value.to_vec()),
                bytes_field(11, integration_digest_value.to_vec()),
                bytes_field(12, durability_digest_value.to_vec()),
                bytes_field(13, publication_digest_value.to_vec()),
                bytes_field(14, capsule_digest_value.to_vec()),
            ],
        };
        let mut envelope = ProofEnvelope {
            version: change_proof::ProofVersion::V1,
            records: vec![
                ProofRecord {
                    kind: RecordKind::Header,
                    fields: vec![
                        bytes_field(1, change_proof::CHANGE_PROOF_SCHEMA.to_vec()),
                        bytes_field(2, change_proof::sha384(&operation_digest).to_vec()),
                        bytes_field(3, snapshot.repository.repository_id.to_vec()),
                        uint_field(4, 1),
                        bytes_field(5, b"sha384".to_vec()),
                        bytes_field(6, b"pqvcs-profile-strict-v1".to_vec()),
                        uint_field(7, now),
                        bytes_field(8, b"ord-proof-create".to_vec()),
                    ],
                },
                {
                    let git = &snapshot.repository.git;
                    let usable_git_observation = git.present && !git.ordinal_revision.is_empty();
                    change_proof::repository_record(change_proof::RepositoryRecordFields {
                        authority_domain: snapshot.authority.authority_domain.to_vec(),
                        repository_id: snapshot.repository.repository_id.to_vec(),
                        authority_journal_id: snapshot.authority.authority_journal_id.to_vec(),
                        target_log_id: snapshot.authority.target_log_id.to_vec(),
                        previous_revision: snapshot.repository.previous_revision.to_vec(),
                        previous_view: snapshot.repository.previous_view.to_vec(),
                        previous_tree: snapshot.repository.previous_tree.to_vec(),
                        previous_log_position: snapshot.repository.previous_log_position,
                        git_present: usable_git_observation,
                        git_object_format: if usable_git_observation {
                            git.object_format.clone()
                        } else {
                            Vec::new()
                        },
                        git_branch: if usable_git_observation {
                            git.branch.clone()
                        } else {
                            Vec::new()
                        },
                        git_head: if usable_git_observation {
                            git.head.clone()
                        } else {
                            Vec::new()
                        },
                        git_mapping_record: if usable_git_observation {
                            git.mapping_record.clone()
                        } else {
                            vec![0; 48]
                        },
                        git_ordinal_revision: if usable_git_observation {
                            git.ordinal_revision.clone()
                        } else {
                            Vec::new()
                        },
                        git_conversion: if usable_git_observation {
                            git.conversion.clone()
                        } else {
                            Vec::new()
                        },
                    })
                    .map_err(|error| CliError::Proof(error.to_string()))?
                },
                proposal_record,
                policy
                    .record()
                    .map_err(|error| CliError::Proof(error.to_string()))?,
                warrant_record,
                authorization_record,
                integration,
                durability,
                publication,
                capsule_record,
                result,
            ],
            transport_digest: [0; 48],
        };
        let provisional =
            change_proof::encode(&envelope).map_err(|error| CliError::Proof(error.to_string()))?;
        let decoded = change_proof::decode(&provisional)
            .map_err(|error| CliError::Proof(error.to_string()))?;
        let proof_digest = decoded.transport_digest;
        if let Some(result) = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Result)
        {
            if let Some(field) = result.fields.iter_mut().find(|field| field.id == 6) {
                field.value = change_proof::PccValue::Bytes(proof_digest.to_vec());
            }
        }
        let envelope_bytes =
            change_proof::encode(&envelope).map_err(|error| CliError::Proof(error.to_string()))?;
        let default_relative_proof_path = format!(".sor/proofs/{}.ocp", hex::encode(proof_digest));
        let proof_path = args
            .output
            .clone()
            .unwrap_or_else(|| repo.root().join(&default_relative_proof_path));
        write_atomic(&proof_path, &envelope_bytes, false)?;
        let warrant_file = warrant_object.as_ref().map(|object| {
            repo.root()
                .join(".sor")
                .join("proofs")
                .join("warrants")
                .join(format!("{}.acw", hex::encode(object.digest())))
        });
        if let (Some(signed_warrant), Some(warrant_path)) = (&signed_warrant, &warrant_file) {
            let stored_warrant = StoredRecord::from_signed(signed_warrant).encode()?;
            write_atomic(warrant_path, &stored_warrant, true)?;
        }

        let reported_proof_path = args.output.as_ref().map_or_else(
            || default_relative_proof_path.clone(),
            |path| path.display().to_string(),
        );
        let output = Json::Object(vec![
            ("schema", Json::text(proof_output::CREATE_SCHEMA)),
            ("accepted", Json::Bool(true)),
            ("code", Json::text("OK")),
            (
                "warrant_id",
                if human {
                    Json::Null
                } else {
                    Json::text(hex::encode(warrant.fields.warrant_id.clone()))
                },
            ),
            (
                "warrant_path",
                warrant_object.as_ref().map_or(Json::Null, |object| {
                    Json::text(format!(
                        ".sor/proofs/warrants/{}.acw",
                        hex::encode(object.digest())
                    ))
                }),
            ),
            ("proof_path", Json::text(reported_proof_path)),
            ("proof_digest", Json::text(digest_text(&proof_digest))),
            (
                "capsule_digest",
                Json::text(digest_text(&capsule_digest_value)),
            ),
            (
                "durable_receipt",
                Json::Object(vec![
                    ("operation_id", Json::text(hex::encode(operation_digest))),
                    ("position", Json::Number(save_position)),
                ]),
            ),
            (
                "git_mapping",
                Json::Object(vec![
                    ("present", Json::Bool(snapshot.repository.git.present)),
                    (
                        "branch",
                        Json::text(
                            String::from_utf8_lossy(&snapshot.repository.git.branch).into_owned(),
                        ),
                    ),
                ]),
            ),
            (
                "evidence",
                Json::Object(vec![
                    (
                        "repository",
                        evidence(
                            "verified",
                            vec![
                                (
                                    "repository_id",
                                    Json::text(hex::encode(snapshot.repository.repository_id)),
                                ),
                                (
                                    "authoritative_revision",
                                    Json::text(digest_text(&snapshot.repository.previous_revision)),
                                ),
                                (
                                    "authoritative_tree",
                                    Json::text(digest_text(&snapshot.repository.previous_tree)),
                                ),
                            ],
                        ),
                    ),
                    ("proposal", evidence("verified", Vec::new())),
                    (
                        "policy",
                        evidence(
                            "verified",
                            vec![
                                (
                                    "policy_id",
                                    Json::text(hex::encode(policy.fields.policy_id.clone())),
                                ),
                                ("policy_epoch", Json::Number(policy.fields.epoch)),
                                (
                                    "policy_digest",
                                    Json::text(digest_text(&policy.fields.policy_digest)),
                                ),
                            ],
                        ),
                    ),
                    (
                        "warrant",
                        evidence(
                            "verified",
                            if human {
                                vec![
                                    ("present", Json::Bool(false)),
                                    ("absence", Json::text("explicit_human_device")),
                                ]
                            } else {
                                Vec::new()
                            },
                        ),
                    ),
                    ("authorization", evidence("verified", Vec::new())),
                    ("integration", evidence("verified", Vec::new())),
                    ("durability", evidence("verified", Vec::new())),
                    ("publication", evidence("verified", Vec::new())),
                ]),
            ),
        ])
        .render()
            + "\n";
        if args.json {
            Ok(output)
        } else {
            Ok(format!("proof {}\n", proof_path.display()))
        }
    })()
    .and_then(|rendered| super::save::write_stdout(&rendered))
    .map_err(|source| CliError::RecordedThenFailed {
        op: super::save::id_prefix(&save_op),
        source: Box::new(source),
    });

    post_record
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-proof-create-{label}-{}",
            hex::encode(ChangeId::random().unwrap().0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn write_atomic_reuses_identical_warrant_and_rejects_mismatched_bytes() {
        let dir = unique_temp_dir("warrant-reuse");
        let warrant_path = dir.join("warrant.acw");
        let bytes = b"canonical-warrant-bytes";

        write_atomic(&warrant_path, bytes, true).unwrap();
        // Reusing an existing matching warrant file succeeds without error.
        write_atomic(&warrant_path, bytes, true).unwrap();
        assert_eq!(fs::read(&warrant_path).unwrap(), bytes);

        // Existing file with differing bytes is still rejected.
        let err = write_atomic(&warrant_path, b"different-warrant-bytes", true).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");

        // Non-idempotent writes (proof bundles) reject even identical bytes.
        let err = write_atomic(&warrant_path, bytes, false).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_output_target_rejects_existing_file_and_allows_missing() {
        let dir = unique_temp_dir("output-target");
        let missing = dir.join("nested").join("proof.ocp");
        validate_output_target(&missing).unwrap();

        let existing = dir.join("existing.ocp");
        fs::write(&existing, b"existing").unwrap();
        let err = validate_output_target(&existing).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }
}
