//! `ord hosted`: explicit local enrollment pins and the client sync gate.
//!
//! These commands never contact a host. `preview` only renders the exact scope,
//! grants, transfer choices, evidence classes and retention terms. `enroll`
//! installs a canonical local pin only after `--approve-digest` repeats the
//! preview digest. `disable-sync` changes only the transfer gate: it does not
//! delete proofs, alter local policy, rewrite the active policy pin or relax
//! offline verification.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};

use pqvcs_kernel::crypto::keys::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, StoredRecord};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    LocalEnrollmentPin, RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_policy::{
    evaluate_canonical_policy_activation, policy_rule_delta_preview, AuthenticatedPolicyRelease,
    HostedPolicyReleaseFacts, PolicyActivationDecision, PolicyActivationPins,
};
use pqvcs_server_core::wire::{PROFILE_DEFAULT_ID, PROFILE_STRICT_ID};

use super::RunContext;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{flush_dir, LockMode, Repo};

const PIN_FILE: &str = "hosted-enrollment";
const POLICY_DIR: &str = "hosted-policy";
const MAX_PIN_BYTES: u64 = 16_384;
const MAX_PREVIEW_BYTES: u64 = 16_384;
const MAX_SIGNER_BYTES: u64 = 16_384;
const MAX_RELEASE_BYTES: u64 = 1_048_576;

const ALL_GRANTS: &[HostedGrant] = &[
    HostedGrant::EnrolledReader,
    HostedGrant::PolicyPublisher,
    HostedGrant::WitnessSubmitter,
    HostedGrant::EvidenceWriter,
    HostedGrant::EvidenceReader,
    HostedGrant::Exporter,
    HostedGrant::Reviewer,
    HostedGrant::RetentionAdministrator,
    HostedGrant::AuditReader,
];

const ALL_TRANSFERS: &[TransferKind] = &[
    TransferKind::PolicyDistribution,
    TransferKind::WitnessOperations,
    TransferKind::EvidenceRetention,
    TransferKind::ReviewSharing,
];

const ALL_EVIDENCE: &[EvidenceClass] = &[
    EvidenceClass::EnrollmentMetadata,
    EvidenceClass::PolicyReleases,
    EvidenceClass::AcceptedProofBytes,
    EvidenceClass::AcwEvidence,
    EvidenceClass::WitnessEvidence,
    EvidenceClass::DependencyObjects,
    EvidenceClass::RefusalReports,
    EvidenceClass::GitMappingObservations,
    EvidenceClass::ReviewEvents,
    EvidenceClass::ServiceAuditMetadata,
];

/// `ord hosted` subcommands.
#[derive(Debug, Subcommand)]
pub enum HostedCommand {
    /// Preview the exact enrollment scope and pin digest without writing anything.
    Preview(PreviewArgs),
    /// Install the previewed pin after repeating its digest.
    Enroll(EnrollArgs),
    /// Remove the local enrollment pin while keeping local proofs and staged policies.
    Unenroll(UnenrollArgs),
    /// Show the installed enrollment pin and sync state.
    Status(StatusArgs),
    /// Validate and install a trusted policy publisher public key into `.sor/signers/`.
    TrustPublisher(TrustPublisherArgs),
    /// Verify and activate a signed policy release from a local file.
    PolicyImport(PolicyImportArgs),
    /// Stop hosted transfers without changing policy or local proofs.
    DisableSync,
    /// Re-enable the transfers selected in the pinned enrollment.
    EnableSync,
}

/// Arguments for `ord hosted preview`.
#[derive(Debug, Args)]
pub struct PreviewArgs {
    /// Exact enrollment parameters.
    #[command(flatten)]
    pub enrollment: EnrollmentArgs,
    /// Optional path to write the canonical `EnrollmentPreview` artifact.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `ord hosted enroll`.
#[derive(Debug, Args)]
pub struct EnrollArgs {
    /// Path to a canonical preview file written by `ord hosted preview --out`.
    #[arg(long)]
    pub from_preview: Option<PathBuf>,
    /// Exact inline enrollment parameters (mutually exclusive with `--from-preview`).
    #[command(flatten)]
    pub enrollment: OptionalEnrollmentArgs,
    /// Hexadecimal digest printed by `ord hosted preview`.
    #[arg(long, value_parser = parse_hex48)]
    pub approve_digest: [u8; 48],
    /// Replace an existing different enrollment pin after verifying `--approve-digest`.
    #[arg(long)]
    pub replace: bool,
}

/// Arguments for `ord hosted unenroll`.
#[derive(Debug, Args)]
pub struct UnenrollArgs {
    /// Confirm removal of the local enrollment pin without repeating its digest.
    #[arg(
        long,
        conflicts_with = "confirm_digest",
        required_unless_present = "confirm_digest"
    )]
    pub yes: bool,
    /// Confirm removal by repeating the pinned preview digest (hexadecimal).
    #[arg(
        long,
        value_parser = parse_hex48,
        conflicts_with = "yes",
        required_unless_present = "yes"
    )]
    pub confirm_digest: Option<[u8; 48]>,
}

/// Arguments for `ord hosted status`.
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `ord hosted trust-publisher`.
#[derive(Debug, Args)]
pub struct TrustPublisherArgs {
    /// Path to a `pqvcs/publickey/v1` publisher public key file.
    pub key_file: PathBuf,
}

/// Arguments for `ord hosted policy-import`.
#[derive(Debug, Args)]
pub struct PolicyImportArgs {
    /// Path to a `pqvcs/storedrecord/v1` signed hosted policy release.
    pub release: PathBuf,
    /// Verify signature, chain, and rule delta preview without staging or activating.
    #[arg(long)]
    pub dry_run: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Complete enrollment input. Repository identity is read from `.sor/config`;
/// every hosted identity and opt-in remains explicit on the command line.
#[derive(Debug, Args)]
pub struct EnrollmentArgs {
    /// Hexadecimal 16-byte hosted team identifier.
    #[arg(long, value_parser = parse_hex16)]
    pub team: [u8; 16],
    /// Hexadecimal 16-byte authority journal identifier.
    #[arg(long, value_parser = parse_hex16)]
    pub authority_journal: [u8; 16],
    /// Hexadecimal 16-byte target log or ref identifier.
    #[arg(long, value_parser = parse_hex16)]
    pub target_log: [u8; 16],
    /// Exact branch or target-log name bytes pinned for policy activation.
    #[arg(long)]
    pub target: String,
    /// Hexadecimal 48-byte trusted policy publisher key identifier.
    #[arg(long, value_parser = parse_hex48)]
    pub trusted_policy_publisher: [u8; 48],
    /// Hexadecimal 48-byte policy-pinned witness roster digest.
    #[arg(long, value_parser = parse_hex48)]
    pub witness_roster_digest: [u8; 48],
    /// Independent grant to request; repeat for each grant.
    #[arg(long = "grant", value_parser = parse_grant, required = true)]
    pub grants: Vec<HostedGrant>,
    /// Transfer class to opt in; repeat for each independent choice.
    #[arg(long = "transfer", value_parser = parse_transfer, required = true)]
    pub transfers: Vec<TransferKind>,
    /// Evidence class approved for transfer; repeat for each class.
    #[arg(long = "evidence", value_parser = parse_evidence, required = true)]
    pub evidence: Vec<EvidenceClass>,
    /// Evidence retention term in logical milliseconds.
    #[arg(long)]
    pub retention_ms: u64,
    /// Post-cancellation export window in logical milliseconds.
    #[arg(long)]
    pub cancellation_export_ms: u64,
}

/// Optional inline enrollment input for `ord hosted enroll`, mutually exclusive
/// with `--from-preview`.
#[derive(Debug, Args)]
pub struct OptionalEnrollmentArgs {
    /// Hexadecimal 16-byte hosted team identifier.
    #[arg(
        long,
        value_parser = parse_hex16,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub team: Option<[u8; 16]>,
    /// Hexadecimal 16-byte authority journal identifier.
    #[arg(
        long,
        value_parser = parse_hex16,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub authority_journal: Option<[u8; 16]>,
    /// Hexadecimal 16-byte target log or ref identifier.
    #[arg(
        long,
        value_parser = parse_hex16,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub target_log: Option<[u8; 16]>,
    /// Exact branch or target-log name bytes pinned for policy activation.
    #[arg(
        long,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub target: Option<String>,
    /// Hexadecimal 48-byte trusted policy publisher key identifier.
    #[arg(
        long,
        value_parser = parse_hex48,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub trusted_policy_publisher: Option<[u8; 48]>,
    /// Hexadecimal 48-byte policy-pinned witness roster digest.
    #[arg(
        long,
        value_parser = parse_hex48,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub witness_roster_digest: Option<[u8; 48]>,
    /// Independent grant to request; repeat for each grant.
    #[arg(
        long = "grant",
        value_parser = parse_grant,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub grants: Vec<HostedGrant>,
    /// Transfer class to opt in; repeat for each independent choice.
    #[arg(
        long = "transfer",
        value_parser = parse_transfer,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub transfers: Vec<TransferKind>,
    /// Evidence class approved for transfer; repeat for each class.
    #[arg(
        long = "evidence",
        value_parser = parse_evidence,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub evidence: Vec<EvidenceClass>,
    /// Evidence retention term in logical milliseconds.
    #[arg(
        long,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub retention_ms: Option<u64>,
    /// Post-cancellation export window in logical milliseconds.
    #[arg(
        long,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub cancellation_export_ms: Option<u64>,
}

impl OptionalEnrollmentArgs {
    fn to_enrollment_args(&self) -> Result<EnrollmentArgs, CliError> {
        let missing = || hosted_error("missing required enrollment parameters");
        Ok(EnrollmentArgs {
            team: self.team.ok_or_else(missing)?,
            authority_journal: self.authority_journal.ok_or_else(missing)?,
            target_log: self.target_log.ok_or_else(missing)?,
            target: self.target.clone().ok_or_else(missing)?,
            trusted_policy_publisher: self.trusted_policy_publisher.ok_or_else(missing)?,
            witness_roster_digest: self.witness_roster_digest.ok_or_else(missing)?,
            grants: self.grants.clone(),
            transfers: self.transfers.clone(),
            evidence: self.evidence.clone(),
            retention_ms: self.retention_ms.ok_or_else(missing)?,
            cancellation_export_ms: self.cancellation_export_ms.ok_or_else(missing)?,
        })
    }
}

/// Dispatches `ord hosted`.
pub fn hosted(command: &HostedCommand, ctx: &RunContext) -> Result<(), CliError> {
    let mode = match command {
        HostedCommand::Preview(_) | HostedCommand::Status(_) => LockMode::Read,
        HostedCommand::PolicyImport(args) if args.dry_run => LockMode::Read,
        HostedCommand::Enroll(_)
        | HostedCommand::Unenroll(_)
        | HostedCommand::TrustPublisher(_)
        | HostedCommand::PolicyImport(_)
        | HostedCommand::DisableSync
        | HostedCommand::EnableSync => LockMode::Write,
    };
    let repo = Repo::open(ctx.repo_dir(), mode)?;
    match command {
        HostedCommand::Preview(args) => preview(&repo, args, ctx),
        HostedCommand::Enroll(args) => enroll(&repo, args, ctx),
        HostedCommand::Unenroll(args) => unenroll(&repo, args),
        HostedCommand::Status(args) => status(&repo, args),
        HostedCommand::TrustPublisher(args) => trust_publisher(&repo, args, ctx),
        HostedCommand::PolicyImport(args) => policy_import(&repo, args, ctx),
        HostedCommand::DisableSync => set_sync(&repo, false),
        HostedCommand::EnableSync => set_sync(&repo, true),
    }
}

fn preview(repo: &Repo, args: &PreviewArgs, ctx: &RunContext) -> Result<(), CliError> {
    let preview = build_preview(repo, &args.enrollment)?;
    let digest = preview
        .digest()
        .map_err(|error| hosted_error(&format!("cannot canonicalize preview: {error}")))?;
    if let Some(out_path) = &args.out {
        let out_path = ctx.resolve_external(out_path);
        let bytes = preview
            .encode_vec()
            .map_err(|error| hosted_error(&format!("cannot encode preview: {error}")))?;
        write_atomic(&out_path, &bytes)?;
    }
    if args.json {
        print!(
            "{}",
            json::success("hosted preview", preview_json(&preview, digest))
        );
    } else {
        print!("{}", preview_text(&preview, digest));
    }
    Ok(())
}

fn enroll(repo: &Repo, args: &EnrollArgs, ctx: &RunContext) -> Result<(), CliError> {
    let preview = if let Some(preview_path) = &args.from_preview {
        let preview_path = ctx.resolve_external(preview_path);
        let bytes = read_bounded(&preview_path, MAX_PREVIEW_BYTES)?;
        let decoded = EnrollmentPreview::decode(&bytes)
            .map_err(|error| hosted_error(&format!("invalid enrollment preview file: {error}")))?;
        let expected_identity = expected_repository_identity(repo)?;
        if decoded.scope.repository != expected_identity {
            return Err(hosted_error(
                "enrollment preview file does not match this repository",
            ));
        }
        decoded
    } else {
        let enrollment = args.enrollment.to_enrollment_args()?;
        build_preview(repo, &enrollment)?
    };
    let pin = LocalEnrollmentPin::approve(preview, args.approve_digest).map_err(|error| {
        hosted_error(&format!("approval does not pin the exact preview: {error}"))
    })?;
    let bytes = pin
        .encode_vec()
        .map_err(|error| hosted_error(&format!("cannot encode enrollment pin: {error}")))?;
    let path = pin_path(repo);
    if path.exists() {
        let existing_bytes = read_bounded(&path, MAX_PIN_BYTES)?;
        match LocalEnrollmentPin::decode(&existing_bytes) {
            Ok(existing)
                if existing.preview_digest == pin.preview_digest
                    && existing.preview == pin.preview =>
            {
                println!("hosted enrollment already pinned");
                return Ok(());
            }
            Ok(_) if args.replace => {
                write_atomic(&path, &bytes)?;
                println!("hosted enrollment replaced; sync enabled");
                return Ok(());
            }
            Ok(_) => {
                return Err(hosted_error(
                    "a different hosted enrollment is already pinned; refusing to replace it; re-run with --replace to replace it",
                ));
            }
            Err(_) if args.replace => {
                write_atomic(&path, &bytes)?;
                println!("hosted enrollment replaced; sync enabled");
                return Ok(());
            }
            Err(error) => {
                return Err(hosted_error(&format!("invalid enrollment pin: {error}")));
            }
        }
    }
    write_atomic(&path, &bytes)?;
    println!("hosted enrollment pinned; sync enabled");
    Ok(())
}

fn unenroll(repo: &Repo, args: &UnenrollArgs) -> Result<(), CliError> {
    let pin = read_pin(repo)?;
    if let Some(digest) = args.confirm_digest {
        if digest != pin.preview_digest {
            return Err(hosted_error(
                "confirmation digest does not match the pinned enrollment",
            ));
        }
    } else if !args.yes {
        return Err(hosted_error(
            "unenroll requires explicit confirmation via --yes or --confirm-digest",
        ));
    }
    let path = pin_path(repo);
    fs::remove_file(&path).map_err(|source| io_error(&path, source))?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    flush_dir(parent)?;
    println!("hosted enrollment removed; local policy and proofs unchanged");
    Ok(())
}

fn status(repo: &Repo, args: &StatusArgs) -> Result<(), CliError> {
    match read_pin_optional(repo)? {
        Some(pin) => {
            if args.json {
                print!("{}", json::success("hosted status", status_json(&pin)));
            } else {
                print!("{}", status_text(&pin));
            }
        }
        None => {
            if args.json {
                print!(
                    "{}",
                    json::success("hosted status", status_unenrolled_json())
                );
            } else {
                print!("{}", status_unenrolled_text());
            }
        }
    }
    Ok(())
}

fn trust_publisher(
    repo: &Repo,
    args: &TrustPublisherArgs,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let key_path = ctx.resolve_external(&args.key_file);
    let bytes = read_bounded(&key_path, MAX_SIGNER_BYTES)?;
    let key_file = PublicKeyFile::decode(&bytes)
        .map_err(|error| hosted_error(&format!("invalid publisher public key file: {error}")))?;
    let signers_dir = repo.dir().join("signers");
    fs::create_dir_all(&signers_dir).map_err(|source| io_error(&signers_dir, source))?;
    crate::keys::ensure_signer_file(repo, &key_file.key)?;
    println!(
        "trusted publisher key installed: {}",
        hex::encode(key_file.key.key_id().as_bytes())
    );
    Ok(())
}

fn set_sync(repo: &Repo, enabled: bool) -> Result<(), CliError> {
    let mut pin = read_pin(repo)?;
    if enabled {
        pin.enable_sync();
    } else {
        pin.disable_sync();
    }
    let bytes = pin
        .encode_vec()
        .map_err(|error| hosted_error(&format!("cannot encode enrollment pin: {error}")))?;
    write_atomic(&pin_path(repo), &bytes)?;
    if enabled {
        println!("hosted sync enabled");
    } else {
        println!("hosted sync disabled; local policy and proofs unchanged");
    }
    Ok(())
}

fn policy_import(repo: &Repo, args: &PolicyImportArgs, ctx: &RunContext) -> Result<(), CliError> {
    let mut pin = read_pin(repo)?;
    if !pin
        .preview
        .transfer_choices
        .permits(TransferKind::PolicyDistribution)
    {
        return Err(hosted_error(
            "policy distribution was not selected by the pinned enrollment",
        ));
    }
    let release_path = ctx.resolve_external(&args.release);
    let release_bytes = read_bounded(&release_path, MAX_RELEASE_BYTES)?;
    let key_id = KeyId(pin.preview.trusted_policy_publisher);
    let key_id_hex = hex::encode(key_id.as_bytes());
    let signer_path = repo.dir().join("signers").join(&key_id_hex);
    let key_bytes = match read_bounded(&signer_path, MAX_SIGNER_BYTES) {
        Ok(bytes) => bytes,
        Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Err(hosted_error(&format!(
                "trusted policy publisher key {key_id_hex} is not installed; run `ord hosted trust-publisher <key-file>` to install it"
            )));
        }
        Err(error) => return Err(error),
    };
    let key_file = PublicKeyFile::decode(&key_bytes).map_err(|error| {
        hosted_error(&format!("invalid trusted publisher signer file: {error}"))
    })?;
    if key_file.key.key_id() != key_id {
        return Err(hosted_error(
            "trusted publisher signer file does not match the pinned key identifier",
        ));
    }
    let stored = StoredRecord::decode(&release_bytes)
        .map_err(|error| hosted_error(&format!("invalid signed policy release: {error}")))?;
    let signed = stored
        .to_signed::<HostedPolicyRelease>()
        .map_err(|error| hosted_error(&format!("invalid signed policy release: {error}")))?;
    let payload = signed
        .decode_payload()
        .map_err(|error| hosted_error(&format!("invalid signed policy release: {error}")))?;
    let expected_key_ids = key_file
        .key
        .component_key_ids()
        .into_iter()
        .map(|(_, key_id)| key_id)
        .collect::<Vec<_>>();
    if payload.header.component_key_ids != expected_key_ids {
        return Err(hosted_error(
            "policy release refused: ERR_HOSTED_POLICY_WRONG_SIGNER at trusted policy publisher",
        ));
    }
    signed
        .verify(repo.config().profile, &key_file.key)
        .map_err(|error| hosted_error(&format!("invalid signed policy release: {error}")))?;
    let record = payload.record;
    let facts = HostedPolicyReleaseFacts {
        team_id: record.team_id,
        repository: record.repository,
        branch_or_target: record.branch_or_target,
        policy_id: record.policy_id,
        epoch: record.epoch,
        version: record.version,
        policy_digest: record.policy_digest,
        predecessor_policy_digest: record.predecessor_policy_digest,
        policy_bytes: record.policy_bytes,
    };
    let pins = PolicyActivationPins {
        team_id: pin.preview.scope.team_id,
        repository: repo.config().repository,
        branch_or_target: &pin.preview.scope.target,
        trusted_policy_publisher: pin.preview.trusted_policy_publisher,
        active_policy: pin.active_policy,
    };
    let decision = evaluate_canonical_policy_activation(
        &pins,
        AuthenticatedPolicyRelease {
            signer_key_id: key_id.as_bytes().to_owned(),
            facts: &facts,
        },
    )
    .map_err(|error| hosted_error(&format!("policy release refused: {error}")))?;
    let candidate_policy = match decision {
        PolicyActivationDecision::AlreadyActive(policy)
        | PolicyActivationDecision::Activate(policy) => policy,
    };
    let previous_policy_bytes = match pin.active_policy {
        None => None,
        Some(current) => Some(staged_policy_bytes(repo, current.digest)?.ok_or_else(|| {
            hosted_error(
                "cannot preview the policy change because the active staged release is missing",
            )
        })?),
    };
    let rule_delta =
        policy_rule_delta_preview(previous_policy_bytes.as_deref(), &facts.policy_bytes)
            .ok_or_else(|| {
                hosted_error(
                    "policy release refused: ERR_HOSTED_POLICY_MALFORMED at canonical policy bytes",
                )
            })?;
    let preview_line = format!(
        "hosted policy preview: epoch {} -> {}; digest {} -> {}; rule_delta = {}",
        pin.active_policy
            .map_or_else(|| "none".to_owned(), |policy| policy.epoch.to_string()),
        candidate_policy.epoch,
        pin.active_policy
            .map_or_else(|| "none".to_owned(), |policy| hex::encode(policy.digest)),
        hex::encode(candidate_policy.digest),
        rule_delta,
    );
    if args.dry_run {
        if args.json {
            print!(
                "{}",
                json::success(
                    "hosted policy-import",
                    policy_import_json(candidate_policy, false, true, &rule_delta)
                )
            );
        } else {
            println!("{preview_line}");
            if matches!(decision, PolicyActivationDecision::AlreadyActive(_)) {
                println!(
                    "hosted policy dry-run: already active (epoch {} digest {}); no changes written",
                    candidate_policy.epoch,
                    hex::encode(candidate_policy.digest)
                );
            } else {
                println!(
                    "hosted policy dry-run: verified epoch {} digest {}; no changes written",
                    candidate_policy.epoch,
                    hex::encode(candidate_policy.digest)
                );
            }
        }
        return Ok(());
    }
    stage_policy_release(repo, candidate_policy.digest, &release_bytes)?;
    let (activated, policy) = match decision {
        PolicyActivationDecision::AlreadyActive(policy) => (false, policy),
        PolicyActivationDecision::Activate(policy) => {
            pin.activate_policy(policy)
                .map_err(|error| hosted_error(&format!("policy activation refused: {error}")))?;
            let encoded = pin
                .encode_vec()
                .map_err(|error| hosted_error(&format!("cannot encode enrollment pin: {error}")))?;
            write_atomic(&pin_path(repo), &encoded)?;
            (true, policy)
        }
    };
    if args.json {
        print!(
            "{}",
            json::success(
                "hosted policy-import",
                policy_import_json(policy, activated, false, &rule_delta)
            )
        );
    } else {
        println!("{preview_line}");
        if activated {
            println!(
                "hosted policy activated: epoch {} digest {}",
                policy.epoch,
                hex::encode(policy.digest)
            );
        } else {
            println!(
                "hosted policy already active: epoch {} digest {}",
                policy.epoch,
                hex::encode(policy.digest)
            );
        }
    }
    Ok(())
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, CliError> {
    let file = File::open(path).map_err(|source| io_error(path, source))?;
    if file
        .metadata()
        .map_err(|source| io_error(path, source))?
        .len()
        > max
    {
        return Err(hosted_error("bounded input exceeds the size limit"));
    }
    let mut bytes = Vec::new();
    file.take(max)
        .read_to_end(&mut bytes)
        .map_err(|source| io_error(path, source))?;
    Ok(bytes)
}

fn staged_policy_bytes(repo: &Repo, digest: [u8; 48]) -> Result<Option<Vec<u8>>, CliError> {
    let path = repo.dir().join(POLICY_DIR).join(hex::encode(digest));
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io_error(&path, source)),
    };
    let stored = StoredRecord::decode(&bytes)
        .map_err(|error| hosted_error(&format!("invalid staged policy release: {error}")))?;
    let signed = stored
        .to_signed::<HostedPolicyRelease>()
        .map_err(|error| hosted_error(&format!("invalid staged policy release: {error}")))?;
    let record = signed
        .decode_record()
        .map_err(|error| hosted_error(&format!("invalid staged policy release: {error}")))?;
    if pqvcs_server_core::change_proof::canonical_policy_digest(&record.policy_bytes) != digest {
        return Err(hosted_error(
            "staged policy release does not match the active policy digest",
        ));
    }
    Ok(Some(record.policy_bytes))
}

fn stage_policy_release(repo: &Repo, digest: [u8; 48], bytes: &[u8]) -> Result<PathBuf, CliError> {
    let dir = repo.dir().join(POLICY_DIR);
    fs::create_dir_all(&dir).map_err(|source| io_error(&dir, source))?;
    let path = dir.join(hex::encode(digest));
    if path.exists() {
        let existing = fs::read(&path).map_err(|source| io_error(&path, source))?;
        if existing != bytes {
            return Err(hosted_error(
                "a different signed release already occupies the staged policy digest",
            ));
        }
    } else {
        write_atomic(&path, bytes)?;
    }
    flush_dir(&dir)?;
    let reread = fs::read(&path).map_err(|source| io_error(&path, source))?;
    if reread != bytes {
        return Err(hosted_error(
            "staged policy release did not survive sync and reread",
        ));
    }
    Ok(path)
}

fn policy_import_json(
    policy: pqvcs_server_core::hosted_enrollment::HostedPolicyPin,
    activated: bool,
    dry_run: bool,
    rule_preview: &str,
) -> Json {
    Json::Object(vec![
        ("schema", Json::text("ordinality.hosted-policy-import.v1")),
        ("activated", Json::Bool(activated)),
        ("dry_run", Json::Bool(dry_run)),
        ("policy_id", Json::text(hex::encode(policy.policy_id))),
        ("epoch", Json::Number(policy.epoch)),
        ("digest", Json::text(hex::encode(policy.digest))),
        ("rule_preview", Json::text(rule_preview)),
    ])
}

fn expected_repository_identity(repo: &Repo) -> Result<HostedRepositoryIdentity, CliError> {
    let config = repo.config();
    let profile = match config.profile {
        Profile::Default => PROFILE_DEFAULT_ID.to_vec(),
        Profile::Strict => PROFILE_STRICT_ID.to_vec(),
    };
    HostedRepositoryIdentity::new(
        config.repository,
        config.format,
        config.hash.name().as_bytes().to_vec(),
        profile,
    )
    .map_err(|error| hosted_error(&error.to_string()))
}

fn build_preview(repo: &Repo, args: &EnrollmentArgs) -> Result<EnrollmentPreview, CliError> {
    let identity = expected_repository_identity(repo)?;
    let scope = HostedScope::new(
        args.team,
        identity,
        args.authority_journal,
        args.target_log,
        args.target.as_bytes().to_vec(),
    )
    .map_err(|error| hosted_error(&error.to_string()))?;
    let mut transfers = TransferChoices::none();
    for transfer in &args.transfers {
        transfers = transfers.with(*transfer);
    }
    EnrollmentPreview::new(
        scope,
        args.trusted_policy_publisher,
        BTreeSet::from_iter(args.grants.iter().copied()),
        transfers,
        BTreeSet::from_iter(args.evidence.iter().copied()),
        RetentionTerms {
            retention_ms: args.retention_ms,
            cancellation_export_ms: args.cancellation_export_ms,
        },
        args.witness_roster_digest,
    )
    .map_err(|error| hosted_error(&error.to_string()))
}

fn read_pin_optional(repo: &Repo) -> Result<Option<LocalEnrollmentPin>, CliError> {
    let path = pin_path(repo);
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io_error(&path, source)),
    };
    let mut bytes = Vec::new();
    file.take(MAX_PIN_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|source| io_error(&path, source))?;
    LocalEnrollmentPin::decode(&bytes)
        .map(Some)
        .map_err(|error| hosted_error(&format!("invalid enrollment pin: {error}")))
}

fn read_pin(repo: &Repo) -> Result<LocalEnrollmentPin, CliError> {
    read_pin_optional(repo)?
        .ok_or_else(|| hosted_error("no hosted enrollment is pinned for this repository"))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let random = hex::encode(ChangeId::random()?.0);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(PIN_FILE);
    let temp = path.with_file_name(format!("{file_name}.tmp-{}-{random}", std::process::id()));
    let written = File::create_new(&temp)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temp, path));
    if let Err(source) = written {
        let _ = fs::remove_file(&temp);
        return Err(io_error(path, source));
    }
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    flush_dir(parent)
}

fn pin_path(repo: &Repo) -> PathBuf {
    repo.dir().join(PIN_FILE)
}

fn names<T: Copy>(items: impl IntoIterator<Item = T>, name: impl Fn(T) -> &'static str) -> String {
    items.into_iter().map(name).collect::<Vec<_>>().join(",")
}

fn preview_json(preview: &EnrollmentPreview, digest: [u8; 48]) -> Json {
    Json::Object(vec![
        (
            "schema",
            Json::text("ordinality.hosted-enrollment-preview.v1"),
        ),
        ("preview_digest", Json::text(hex::encode(digest))),
        ("team", Json::text(hex::encode(preview.scope.team_id))),
        (
            "repository",
            Json::text(hex::encode(preview.scope.repository.repository_id)),
        ),
        (
            "repository_format",
            Json::Number(preview.scope.repository.format),
        ),
        (
            "hash_algorithm",
            Json::text(String::from_utf8_lossy(
                &preview.scope.repository.hash_algorithm,
            )),
        ),
        (
            "signature_profile",
            Json::text(String::from_utf8_lossy(
                &preview.scope.repository.signature_profile,
            )),
        ),
        (
            "authority_journal",
            Json::text(hex::encode(preview.scope.authority_journal_id)),
        ),
        (
            "target_log",
            Json::text(hex::encode(preview.scope.target_log_id)),
        ),
        (
            "target",
            Json::text(String::from_utf8_lossy(&preview.scope.target)),
        ),
        (
            "trusted_policy_publisher",
            Json::text(hex::encode(preview.trusted_policy_publisher)),
        ),
        (
            "requested_grants",
            Json::Array(
                preview
                    .requested_grants
                    .iter()
                    .map(|grant| Json::text(grant.name()))
                    .collect(),
            ),
        ),
        (
            "transfer_choices",
            Json::Array(
                transfer_names(preview)
                    .into_iter()
                    .map(Json::text)
                    .collect(),
            ),
        ),
        (
            "evidence_classes",
            Json::Array(
                preview
                    .selected_evidence
                    .iter()
                    .map(|class| Json::text(class.name()))
                    .collect(),
            ),
        ),
        (
            "retention",
            Json::Object(vec![
                (
                    "retention_ms",
                    Json::Number(preview.retention_terms.retention_ms),
                ),
                (
                    "cancellation_export_ms",
                    Json::Number(preview.retention_terms.cancellation_export_ms),
                ),
            ]),
        ),
        (
            "witness_roster_digest",
            Json::text(hex::encode(preview.witness_roster_digest)),
        ),
    ])
}

fn preview_text(preview: &EnrollmentPreview, digest: [u8; 48]) -> String {
    format!(
        "hosted enrollment preview\npreview_digest = {}\nteam = {}\nrepository = {}\nrepository_format = {}\nhash_algorithm = {}\nsignature_profile = {}\nauthority_journal = {}\ntarget_log = {}\ntarget = {}\ntrusted_policy_publisher = {}\nrequested_grants = {}\ntransfer_choices = {}\nevidence_classes = {}\nretention_ms = {}\ncancellation_export_ms = {}\nwitness_roster_digest = {}\n",
        hex::encode(digest),
        hex::encode(preview.scope.team_id),
        hex::encode(preview.scope.repository.repository_id),
        preview.scope.repository.format,
        String::from_utf8_lossy(&preview.scope.repository.hash_algorithm),
        String::from_utf8_lossy(&preview.scope.repository.signature_profile),
        hex::encode(preview.scope.authority_journal_id),
        hex::encode(preview.scope.target_log_id),
        String::from_utf8_lossy(&preview.scope.target),
        hex::encode(preview.trusted_policy_publisher),
        names(&preview.requested_grants, |grant| grant.name()),
        transfer_names(preview).join(","),
        names(&preview.selected_evidence, |class| class.name()),
        preview.retention_terms.retention_ms,
        preview.retention_terms.cancellation_export_ms,
        hex::encode(preview.witness_roster_digest),
    )
}

fn status_json(pin: &LocalEnrollmentPin) -> Json {
    Json::Object(vec![
        ("enrolled", Json::Bool(true)),
        (
            "preview_digest",
            Json::text(hex::encode(pin.preview_digest)),
        ),
        ("team", Json::text(hex::encode(pin.preview.scope.team_id))),
        (
            "repository",
            Json::text(hex::encode(pin.preview.scope.repository.repository_id)),
        ),
        ("sync_enabled", Json::Bool(pin.sync_enabled)),
        (
            "active_policy",
            pin.active_policy.map_or(Json::Null, |policy| {
                Json::Object(vec![
                    ("policy_id", Json::text(hex::encode(policy.policy_id))),
                    ("epoch", Json::Number(policy.epoch)),
                    ("digest", Json::text(hex::encode(policy.digest))),
                ])
            }),
        ),
        ("last_sync", Json::text(pin.last_sync.name())),
    ])
}

fn status_text(pin: &LocalEnrollmentPin) -> String {
    let policy = pin.active_policy.map_or("none".to_owned(), |policy| {
        format!(
            "policy_id {} epoch {} digest {}",
            hex::encode(policy.policy_id),
            policy.epoch,
            hex::encode(policy.digest)
        )
    });
    format!(
        "hosted enrollment\nenrolled = true\npreview_digest = {}\nteam = {}\nrepository = {}\nsync_enabled = {}\nactive_policy = {}\nlast_sync = {}\n",
        hex::encode(pin.preview_digest),
        hex::encode(pin.preview.scope.team_id),
        hex::encode(pin.preview.scope.repository.repository_id),
        pin.sync_enabled,
        policy,
        pin.last_sync.name(),
    )
}

fn status_unenrolled_json() -> Json {
    Json::Object(vec![
        ("enrolled", Json::Bool(false)),
        (
            "next_step",
            Json::text(
                "run `ord hosted preview --out <file> ...` to inspect enrollment terms before enrolling",
            ),
        ),
    ])
}

fn status_unenrolled_text() -> String {
    "hosted enrollment\nenrolled = false\nnext_step = run `ord hosted preview --out <file> ...` to inspect enrollment terms, then `ord hosted enroll --from-preview <file> --approve-digest <digest>`\n"
        .to_owned()
}

fn transfer_names(preview: &EnrollmentPreview) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (enabled, name) in [
        (
            preview.transfer_choices.policy_distribution,
            TransferKind::PolicyDistribution.name(),
        ),
        (
            preview.transfer_choices.witness_operations,
            TransferKind::WitnessOperations.name(),
        ),
        (
            preview.transfer_choices.evidence_retention,
            TransferKind::EvidenceRetention.name(),
        ),
        (
            preview.transfer_choices.review_sharing,
            TransferKind::ReviewSharing.name(),
        ),
    ] {
        if enabled {
            out.push(name);
        }
    }
    out
}

fn parse_grant(text: &str) -> Result<HostedGrant, String> {
    HostedGrant::parse(text).ok_or_else(|| {
        format!(
            "unknown hosted grant {text}; valid values: {}",
            names(ALL_GRANTS.iter().copied(), HostedGrant::name)
        )
    })
}

fn parse_transfer(text: &str) -> Result<TransferKind, String> {
    TransferKind::parse(text).ok_or_else(|| {
        format!(
            "unknown transfer choice {text}; valid values: {}",
            names(ALL_TRANSFERS.iter().copied(), TransferKind::name)
        )
    })
}

fn parse_evidence(text: &str) -> Result<EvidenceClass, String> {
    EvidenceClass::parse(text).ok_or_else(|| {
        format!(
            "unknown evidence class {text}; valid values: {}",
            names(ALL_EVIDENCE.iter().copied(), EvidenceClass::name)
        )
    })
}

fn parse_hex16(text: &str) -> Result<[u8; 16], String> {
    parse_hex(text)
}

fn parse_hex48(text: &str) -> Result<[u8; 48], String> {
    parse_hex(text)
}

fn parse_hex<const N: usize>(text: &str) -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    if hex::decode_to_slice(text, &mut out).is_err() {
        return Err(format!(
            "expected {N} hexadecimal bytes ({} hex characters)",
            N.saturating_mul(2)
        ));
    }
    Ok(out)
}

fn hosted_error(message: &str) -> CliError {
    CliError::HostedEnrollment(message.to_owned())
}

fn io_error(path: &Path, source: std::io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::crypto::keys::KeyPair;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::record::SignedRecord;
    use pqvcs_server_core::change_proof::canonical_policy_digest;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "pqvcs-cli-hosted-test-{name}-{}-{}",
                std::process::id(),
                hex::encode(ChangeId::random().unwrap().0)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn policy_import_refuses_undecodable_policy_bytes_before_staging_or_activation() {
        let dir = TempDir::new("undecodable-policy");
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let key = KeyPair::generate(Profile::Default).unwrap();
        let signer_dir = repo.dir().join("signers");
        fs::create_dir_all(&signer_dir).unwrap();
        fs::write(
            signer_dir.join(hex::encode(key.key_id().as_bytes())),
            PublicKeyFile {
                key: key.public().clone(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

        let identity = HostedRepositoryIdentity::new(
            repo.config().repository,
            repo.config().format,
            repo.config().hash.name().as_bytes().to_vec(),
            PROFILE_DEFAULT_ID.to_vec(),
        )
        .unwrap();
        let scope = HostedScope::new(
            [1; 16],
            identity,
            [2; 16],
            [3; 16],
            b"refs/heads/main".to_vec(),
        )
        .unwrap();
        let preview = EnrollmentPreview::new(
            scope,
            *key.key_id().as_bytes(),
            BTreeSet::from([HostedGrant::EnrolledReader]),
            TransferChoices::none().with(TransferKind::PolicyDistribution),
            BTreeSet::from([EvidenceClass::PolicyReleases]),
            RetentionTerms {
                retention_ms: 100_000,
                cancellation_export_ms: 10_000,
            },
            [4; 48],
        )
        .unwrap();
        let digest = preview.digest().unwrap();
        let pin = LocalEnrollmentPin::approve(preview, digest).unwrap();
        let pin_bytes = pin.encode_vec().unwrap();
        write_atomic(&pin_path(&repo), &pin_bytes).unwrap();

        let invalid_policy_bytes = b"not-a-canonical-policy".to_vec();
        let policy_digest = canonical_policy_digest(&invalid_policy_bytes);
        let record = HostedPolicyRelease {
            team_id: vec![1; 16],
            repository: repo.config().repository.to_vec(),
            branch_or_target: b"refs/heads/main".to_vec(),
            policy_id: vec![8; 48],
            epoch: 0,
            version: 0,
            policy_digest: policy_digest.to_vec(),
            predecessor_policy_digest: Vec::new(),
            policy_bytes: invalid_policy_bytes,
        };
        let signed = SignedRecord::sign(&record, &key, Profile::Default).unwrap();
        let release_path = dir.0.join("bad-policy.bin");
        fs::write(
            &release_path,
            StoredRecord::from_signed(&signed).encode().unwrap(),
        )
        .unwrap();

        let result = policy_import(
            &repo,
            &PolicyImportArgs {
                release: release_path,
                dry_run: false,
                json: false,
            },
            &RunContext::current().unwrap(),
        );
        assert!(
            result.is_err(),
            "undecodable policy_bytes must fail closed before activation"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("ERR_HOSTED_POLICY_MALFORMED"),
            "expected ERR_HOSTED_POLICY_MALFORMED, got: {err}"
        );
        assert!(
            !repo
                .dir()
                .join(POLICY_DIR)
                .join(hex::encode(policy_digest))
                .exists(),
            "invalid policy release must not be staged"
        );
        assert_eq!(
            fs::read(pin_path(&repo)).unwrap(),
            pin_bytes,
            "enrollment pin must remain unchanged on refusal"
        );
    }
}
