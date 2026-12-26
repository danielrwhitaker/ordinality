//! `ord hosted`: explicit local enrollment pins and the client sync gate.
//!
//! These commands never contact a host. `preview` only renders the exact scope,
//! grants, transfer choices, evidence classes and retention terms. `enroll`
//! installs a canonical local pin only after `--approve-digest` repeats the
//! preview digest. `disable-sync` changes only the transfer gate: it does not
//! delete proofs, alter local policy, rewrite the active policy pin or relax
//! offline verification.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};

use pqvcs_kernel::atomic_rename;
use pqvcs_kernel::crypto::keys::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, StoredRecord};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire::hosted_bundle::SignedEnrollmentBundle;
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    LocalEnrollmentPin, RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_wire::hosted_policy::{
    evaluate_canonical_policy_activation, policy_rule_delta_preview, AuthenticatedPolicyRelease,
    HostedPolicyReleaseFacts, PolicyActivationDecision, PolicyActivationPins,
};
use pqvcs_wire::wire::{PROFILE_DEFAULT_ID, PROFILE_STRICT_ID};

use super::hosted_bundle::{
    load_and_verify_bundle, write_transport_profile, OptionalEnrollmentArgs,
    OptionalPreviewEnrollmentArgs,
};
#[cfg(feature = "hosted-client")]
pub use super::hosted_online::{PolicyPullArgs, ProofPushArgs, SyncStatusArgs};
use crate::error::CliError;
use crate::json::{self, JsonObject, JsonSink};
use crate::repo::{flush_dir, LockMode, Repo};
use crate::temp_name;
use crate::RunContext;

const PIN_FILE: &str = "hosted-enrollment";
const POLICY_DIR: &str = "hosted-policy";
pub(crate) const TRANSPORT_PROFILE_FILE: &str = "hosted-transport";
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

/// Local-only enrollment pin, signed policy, and sync-gate management.
///
/// These subcommands manage local pins and policy state and never contact a remote host.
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
    /// Validate and install a trusted policy publisher public key into `.ord/signers/`.
    TrustPublisher(TrustPublisherArgs),
    /// Verify and activate a signed policy release from a local file.
    PolicyImport(PolicyImportArgs),
    /// Disable the offline local transfer gate without contacting a host or changing policy or local proofs.
    DisableSync,
    /// Re-enable the offline local transfer gate for the pinned enrollment without contacting a host.
    EnableSync,
    /// Fetch, verify, and activate the latest signed policy release from the pinned appliance over TLS.
    #[cfg(feature = "hosted-client")]
    PolicyPull(PolicyPullArgs),
    /// Push a local `.ocp` change proof bundle to the pinned appliance over TLS.
    #[cfg(feature = "hosted-client")]
    ProofPush(ProofPushArgs),
    /// Query remote policy sync status from the pinned appliance over TLS.
    #[cfg(feature = "hosted-client")]
    SyncStatus(SyncStatusArgs),
}

/// Arguments for `ord hosted preview`.
#[derive(Debug, Args)]
pub struct PreviewArgs {
    /// Path or HTTPS URL to a signed enrollment bundle exported by an appliance.
    #[arg(long)]
    pub from_bundle: Option<String>,
    /// Optional DER root CA certificate path for verifying an HTTPS enrollment bundle URL.
    #[arg(long)]
    pub bundle_ca: Option<PathBuf>,
    /// Exact enrollment parameters (mutually exclusive with `--from-bundle`).
    #[command(flatten)]
    pub(crate) enrollment: OptionalPreviewEnrollmentArgs,
    /// Optional path to write the canonical `EnrollmentPreview` artifact.
    #[arg(
        short = 'o',
        long = "output",
        visible_alias = "out",
        value_name = "PATH"
    )]
    pub out: Option<PathBuf>,
}

/// Arguments for `ord hosted enroll`.
#[derive(Debug, Args)]
pub struct EnrollArgs {
    /// Path to a canonical preview file written by `ord hosted preview --out`.
    #[arg(long, conflicts_with = "from_bundle")]
    pub from_preview: Option<PathBuf>,
    /// Path or HTTPS URL to a signed enrollment bundle exported by an appliance.
    #[arg(long, conflicts_with = "from_preview")]
    pub from_bundle: Option<String>,
    /// Optional DER root CA certificate path for verifying an HTTPS enrollment bundle URL.
    #[arg(long)]
    pub bundle_ca: Option<PathBuf>,
    /// Optional path to client mTLS credentials saved alongside the appliance transport profile.
    #[arg(long)]
    pub client_credentials: Option<PathBuf>,
    /// Exact inline enrollment parameters (mutually exclusive with `--from-preview` and `--from-bundle`).
    #[command(flatten)]
    pub(crate) enrollment: OptionalEnrollmentArgs,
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
        short = 'y',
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
pub struct StatusArgs {}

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
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// Complete enrollment input. Repository identity is read from `.ord/config`;
/// every hosted identity and opt-in remains explicit on the command line.
#[derive(Debug, Args)]
pub(crate) struct EnrollmentArgs {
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

/// Dispatches `ord hosted`.
pub fn hosted(command: &HostedCommand, ctx: &RunContext) -> Result<(), CliError> {
    let mode = match command {
        HostedCommand::Preview(_) | HostedCommand::Status(_) => LockMode::Read,
        HostedCommand::PolicyImport(args) if args.dry_run => LockMode::Read,
        #[cfg(feature = "hosted-client")]
        HostedCommand::PolicyPull(args) if args.dry_run => LockMode::Read,
        #[cfg(feature = "hosted-client")]
        HostedCommand::ProofPush(_) | HostedCommand::SyncStatus(_) => LockMode::Read,
        HostedCommand::Enroll(_)
        | HostedCommand::Unenroll(_)
        | HostedCommand::TrustPublisher(_)
        | HostedCommand::PolicyImport(_)
        | HostedCommand::DisableSync
        | HostedCommand::EnableSync => LockMode::Write,
        #[cfg(feature = "hosted-client")]
        HostedCommand::PolicyPull(_) => LockMode::Write,
    };
    let repo = ctx.open_repo_without_oplog_check(mode)?;
    match command {
        HostedCommand::Preview(args) => preview(&repo, args, ctx),
        HostedCommand::Enroll(args) => enroll(&repo, args, ctx),
        HostedCommand::Unenroll(args) => unenroll(&repo, args, ctx),
        HostedCommand::Status(args) => status(&repo, args, ctx),
        HostedCommand::TrustPublisher(args) => trust_publisher(&repo, args, ctx),
        HostedCommand::PolicyImport(args) => policy_import(&repo, args, ctx),
        HostedCommand::DisableSync => set_sync(&repo, false, ctx),
        HostedCommand::EnableSync => set_sync(&repo, true, ctx),
        #[cfg(feature = "hosted-client")]
        HostedCommand::PolicyPull(args) => super::hosted_online::policy_pull(&repo, args, ctx),
        #[cfg(feature = "hosted-client")]
        HostedCommand::ProofPush(args) => super::hosted_online::proof_push(&repo, args, ctx),
        #[cfg(feature = "hosted-client")]
        HostedCommand::SyncStatus(args) => super::hosted_online::sync_status(&repo, args, ctx),
    }
}

fn preview(repo: &Repo, args: &PreviewArgs, ctx: &RunContext) -> Result<(), CliError> {
    let preview = if let Some(bundle_source) = &args.from_bundle {
        let (bundle, _) = load_and_verify_bundle(bundle_source, args.bundle_ca.as_ref(), ctx)?;
        let identity = expected_repository_identity(repo)?;
        bundle
            .payload
            .to_preview(identity)
            .map_err(|error| hosted_error(&format!("invalid enrollment bundle scope: {error}")))?
    } else {
        let enrollment = args.enrollment.to_enrollment_args()?;
        build_preview(repo, &enrollment)?
    };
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
    if ctx.is_json() {
        json::print_success_stream(ctx, "hosted preview", |w| {
            w.object(|obj| write_preview_json(obj, &preview, digest));
        })?;
    } else {
        ctx.print_human(&preview_text(&preview, digest))?;
    }
    Ok(())
}

fn enroll(repo: &Repo, args: &EnrollArgs, ctx: &RunContext) -> Result<(), CliError> {
    let mut verified_bundle: Option<(SignedEnrollmentBundle, PublicKeyFile)> = None;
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
    } else if let Some(bundle_source) = &args.from_bundle {
        let (bundle, key_file) =
            load_and_verify_bundle(bundle_source, args.bundle_ca.as_ref(), ctx)?;
        let expected_identity = expected_repository_identity(repo)?;
        let decoded = bundle
            .payload
            .to_preview(expected_identity)
            .map_err(|error| hosted_error(&format!("invalid enrollment bundle scope: {error}")))?;
        verified_bundle = Some((bundle, key_file));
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
    let mut installed_status = "hosted enrollment pinned; sync enabled\n";
    if path.exists() {
        let existing_bytes = read_bounded(&path, MAX_PIN_BYTES)?;
        match LocalEnrollmentPin::decode(&existing_bytes) {
            Ok(existing)
                if existing.preview_digest == pin.preview_digest
                    && existing.preview == pin.preview =>
            {
                if let Some((bundle, key_file)) = &verified_bundle {
                    let signers_dir = repo.dir().join("signers");
                    fs::create_dir_all(&signers_dir)
                        .map_err(|source| CliError::io(&signers_dir, source))?;
                    crate::keys::ensure_signer_file(repo, &key_file.key)?;
                    write_transport_profile(repo, bundle, args.client_credentials.as_ref(), ctx)?;
                }
                ctx.print_human("hosted enrollment already pinned\n")?;
                return Ok(());
            }
            Ok(_) if args.replace => {
                write_atomic(&path, &bytes)?;
                installed_status = "hosted enrollment replaced; sync enabled\n";
            }
            Ok(_) => {
                return Err(hosted_error(
                    "a different hosted enrollment is already pinned; refusing to replace it; re-run with --replace to replace it",
                ));
            }
            Err(_) if args.replace => {
                write_atomic(&path, &bytes)?;
                installed_status = "hosted enrollment replaced; sync enabled\n";
            }
            Err(error) => {
                return Err(hosted_error(&format!("invalid enrollment pin: {error}")));
            }
        }
    } else {
        write_atomic(&path, &bytes)?;
    }
    if let Some((bundle, key_file)) = &verified_bundle {
        let signers_dir = repo.dir().join("signers");
        fs::create_dir_all(&signers_dir).map_err(|source| CliError::io(&signers_dir, source))?;
        crate::keys::ensure_signer_file(repo, &key_file.key)?;
        write_transport_profile(repo, bundle, args.client_credentials.as_ref(), ctx)?;
    }
    ctx.print_human(installed_status)?;
    Ok(())
}

fn unenroll(repo: &Repo, args: &UnenrollArgs, ctx: &RunContext) -> Result<(), CliError> {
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
    fs::remove_file(&path).map_err(|source| CliError::io(path.as_path(), source))?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    flush_dir(parent)?;
    ctx.print_human("hosted enrollment removed; local policy and proofs unchanged\n")?;
    Ok(())
}

fn status(repo: &Repo, _args: &StatusArgs, ctx: &RunContext) -> Result<(), CliError> {
    match read_pin_optional(repo)? {
        Some(pin) => {
            if ctx.is_json() {
                json::print_success_stream(ctx, "hosted status", |w| {
                    w.object(|obj| write_status_json(obj, &pin));
                })?;
            } else {
                ctx.print_human(&status_text(&pin))?;
            }
        }
        None => {
            if ctx.is_json() {
                json::print_success_stream(ctx, "hosted status", |w| {
                    w.object(write_status_unenrolled_json);
                })?;
            } else {
                ctx.print_human(&status_unenrolled_text())?;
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
    fs::create_dir_all(&signers_dir)
        .map_err(|source| CliError::io(signers_dir.as_path(), source))?;
    crate::keys::ensure_signer_file(repo, &key_file.key)?;
    ctx.print_human(&format!(
        "trusted publisher key installed: {}\n",
        hex::encode(key_file.key.key_id().as_bytes())
    ))?;
    Ok(())
}

fn set_sync(repo: &Repo, enabled: bool, ctx: &RunContext) -> Result<(), CliError> {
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
        ctx.print_human("hosted sync enabled\n")?;
    } else {
        ctx.print_human("hosted sync disabled; local policy and proofs unchanged\n")?;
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
    verify_and_activate_policy_bytes(
        repo,
        &mut pin,
        &release_bytes,
        args.dry_run,
        "hosted policy-import",
        ctx,
    )
}

pub(crate) fn verify_and_activate_policy_bytes(
    repo: &Repo,
    pin: &mut LocalEnrollmentPin,
    release_bytes: &[u8],
    dry_run: bool,
    command_label: &'static str,
    ctx: &RunContext,
) -> Result<(), CliError> {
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
    let stored = StoredRecord::decode(release_bytes)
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
    if dry_run {
        if ctx.is_json() {
            json::print_success_stream(ctx, command_label, |w| {
                w.object(|obj| {
                    write_policy_import_json(obj, candidate_policy, false, true, &rule_delta);
                });
            })?;
        } else {
            let status_line = if matches!(decision, PolicyActivationDecision::AlreadyActive(_)) {
                format!(
                    "hosted policy dry-run: already active (epoch {} digest {}); no changes written",
                    candidate_policy.epoch,
                    hex::encode(candidate_policy.digest)
                )
            } else {
                format!(
                    "hosted policy dry-run: verified epoch {} digest {}; no changes written",
                    candidate_policy.epoch,
                    hex::encode(candidate_policy.digest)
                )
            };
            ctx.print_human(&format!("{preview_line}\n{status_line}\n"))?;
        }
        return Ok(());
    }
    stage_policy_release(repo, candidate_policy.digest, release_bytes)?;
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
    if ctx.is_json() {
        json::print_success_stream(ctx, command_label, |w| {
            w.object(|obj| write_policy_import_json(obj, policy, activated, false, &rule_delta));
        })?;
    } else {
        let status_line = if activated {
            format!(
                "hosted policy activated: epoch {} digest {}",
                policy.epoch,
                hex::encode(policy.digest)
            )
        } else {
            format!(
                "hosted policy already active: epoch {} digest {}",
                policy.epoch,
                hex::encode(policy.digest)
            )
        };
        ctx.print_human(&format!("{preview_line}\n{status_line}\n"))?;
    }
    Ok(())
}

pub(crate) fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, CliError> {
    match regular_file::read_bounded(path, max) {
        Ok(BoundedFile::Bytes(bytes)) => Ok(bytes),
        Ok(BoundedFile::TooLarge) => Err(hosted_error("bounded input exceeds the size limit")),
        Ok(BoundedFile::NotFound) => Err(CliError::io(
            path,
            std::io::Error::from(std::io::ErrorKind::NotFound),
        )),
        Ok(BoundedFile::NotRegular) => Err(CliError::io(
            path,
            std::io::Error::new(std::io::ErrorKind::InvalidData, "expected a regular file"),
        )),
        Err(source) => Err(CliError::io(path, source)),
    }
}

fn staged_policy_bytes(repo: &Repo, digest: [u8; 48]) -> Result<Option<Vec<u8>>, CliError> {
    let path = repo.dir().join(POLICY_DIR).join(hex::encode(digest));
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(CliError::io(path.as_path(), source)),
    };
    let stored = StoredRecord::decode(&bytes)
        .map_err(|error| hosted_error(&format!("invalid staged policy release: {error}")))?;
    let signed = stored
        .to_signed::<HostedPolicyRelease>()
        .map_err(|error| hosted_error(&format!("invalid staged policy release: {error}")))?;
    let record = signed
        .decode_record()
        .map_err(|error| hosted_error(&format!("invalid staged policy release: {error}")))?;
    if pqvcs_wire_proofs::change_proof::canonical_policy_digest(&record.policy_bytes) != digest {
        return Err(hosted_error(
            "staged policy release does not match the active policy digest",
        ));
    }
    Ok(Some(record.policy_bytes))
}

fn stage_policy_release(repo: &Repo, digest: [u8; 48], bytes: &[u8]) -> Result<PathBuf, CliError> {
    let dir = repo.dir().join(POLICY_DIR);
    fs::create_dir_all(&dir).map_err(|source| CliError::io(dir.as_path(), source))?;
    let path = dir.join(hex::encode(digest));
    if path.exists() {
        let existing = fs::read(&path).map_err(|source| CliError::io(path.as_path(), source))?;
        if existing != bytes {
            return Err(hosted_error(
                "a different signed release already occupies the staged policy digest",
            ));
        }
    } else {
        write_atomic(&path, bytes)?;
    }
    flush_dir(&dir)?;
    let reread = fs::read(&path).map_err(|source| CliError::io(path.as_path(), source))?;
    if reread != bytes {
        return Err(hosted_error(
            "staged policy release did not survive sync and reread",
        ));
    }
    Ok(path)
}

fn write_policy_import_json<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    policy: pqvcs_wire::hosted_enrollment::HostedPolicyPin,
    activated: bool,
    dry_run: bool,
    rule_preview: &str,
) {
    w.field_str("schema", "ordinality.hosted-policy-import.v1");
    w.field_bool("activated", activated);
    w.field_bool("dry_run", dry_run);
    w.field_str("policy_id", &hex::encode(policy.policy_id));
    w.field_u64("epoch", policy.epoch);
    w.field_str("digest", &hex::encode(policy.digest));
    w.field_str("rule_preview", rule_preview);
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
    let bytes = match regular_file::read_bounded(&path, MAX_PIN_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => return Ok(None),
        Ok(BoundedFile::TooLarge) => {
            return Err(hosted_error("enrollment pin exceeds the size limit"));
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::io(
                path,
                std::io::Error::new(std::io::ErrorKind::InvalidData, "expected a regular file"),
            ));
        }
        Err(source) => return Err(CliError::io(path, source)),
    };
    LocalEnrollmentPin::decode(&bytes)
        .map(Some)
        .map_err(|error| hosted_error(&format!("invalid enrollment pin: {error}")))
}

pub(crate) fn read_pin(repo: &Repo) -> Result<LocalEnrollmentPin, CliError> {
    read_pin_optional(repo)?
        .ok_or_else(|| hosted_error("no hosted enrollment is pinned for this repository"))
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(PIN_FILE);
    let (temp, mut file) =
        temp_name::create_temp_file(parent, |suffix| format!("{file_name}.tmp-{suffix}"))
            .map_err(|(err_path, source)| CliError::io(err_path, source))?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let renamed = written.and_then(|()| atomic_rename::rename_with_retry(&temp, path));
    if let Err(source) = renamed {
        let _ = fs::remove_file(&temp);
        return Err(CliError::io(path, source));
    }
    flush_dir(parent)
}

fn pin_path(repo: &Repo) -> PathBuf {
    repo.dir().join(PIN_FILE)
}

fn names<T: Copy>(items: impl IntoIterator<Item = T>, name: impl Fn(T) -> &'static str) -> String {
    items.into_iter().map(name).collect::<Vec<_>>().join(",")
}

fn write_preview_json<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    preview: &EnrollmentPreview,
    digest: [u8; 48],
) {
    w.field_str("schema", "ordinality.hosted-enrollment-preview.v1");
    w.field_str("preview_digest", &hex::encode(digest));
    w.field_str("team", &hex::encode(preview.scope.team_id));
    w.field_str(
        "repository",
        &hex::encode(preview.scope.repository.repository_id),
    );
    w.field_u64("repository_format", preview.scope.repository.format);
    w.field_str(
        "hash_algorithm",
        &String::from_utf8_lossy(&preview.scope.repository.hash_algorithm),
    );
    w.field_str(
        "signature_profile",
        &String::from_utf8_lossy(&preview.scope.repository.signature_profile),
    );
    w.field_str(
        "authority_journal",
        &hex::encode(preview.scope.authority_journal_id),
    );
    w.field_str("target_log", &hex::encode(preview.scope.target_log_id));
    w.field_str("target", &String::from_utf8_lossy(&preview.scope.target));
    w.field_str(
        "trusted_policy_publisher",
        &hex::encode(preview.trusted_policy_publisher),
    );
    w.field_array("requested_grants", |arr| {
        for grant in &preview.requested_grants {
            arr.str(grant.name());
        }
    });
    w.field_array("transfer_choices", |arr| {
        for name in transfer_names(preview) {
            arr.str(name);
        }
    });
    w.field_array("evidence_classes", |arr| {
        for class in &preview.selected_evidence {
            arr.str(class.name());
        }
    });
    w.field_object("retention", |obj| {
        obj.field_u64("retention_ms", preview.retention_terms.retention_ms);
        obj.field_u64(
            "cancellation_export_ms",
            preview.retention_terms.cancellation_export_ms,
        );
    });
    w.field_str(
        "witness_roster_digest",
        &hex::encode(preview.witness_roster_digest),
    );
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

fn write_status_json<S: JsonSink>(w: &mut JsonObject<'_, S>, pin: &LocalEnrollmentPin) {
    w.field_bool("enrolled", true);
    w.field_str("preview_digest", &hex::encode(pin.preview_digest));
    w.field_str("team", &hex::encode(pin.preview.scope.team_id));
    w.field_str(
        "repository",
        &hex::encode(pin.preview.scope.repository.repository_id),
    );
    w.field_bool("sync_enabled", pin.sync_enabled);
    if let Some(policy) = pin.active_policy {
        w.field_object("active_policy", |obj| {
            obj.field_str("policy_id", &hex::encode(policy.policy_id));
            obj.field_u64("epoch", policy.epoch);
            obj.field_str("digest", &hex::encode(policy.digest));
        });
    } else {
        w.field_null("active_policy");
    }
    w.field_str("last_sync", pin.last_sync.name());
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

fn write_status_unenrolled_json<S: JsonSink>(w: &mut JsonObject<'_, S>) {
    w.field_bool("enrolled", false);
    w.field_str(
        "next_step",
        "run `ord hosted preview --out <file> ...` to inspect enrollment terms before enrolling",
    );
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

pub(crate) fn parse_grant(text: &str) -> Result<HostedGrant, String> {
    HostedGrant::parse(text).ok_or_else(|| {
        format!(
            "unknown hosted grant {text}; valid values: {}",
            names(ALL_GRANTS.iter().copied(), HostedGrant::name)
        )
    })
}

pub(crate) fn parse_transfer(text: &str) -> Result<TransferKind, String> {
    TransferKind::parse(text).ok_or_else(|| {
        format!(
            "unknown transfer choice {text}; valid values: {}",
            names(ALL_TRANSFERS.iter().copied(), TransferKind::name)
        )
    })
}

pub(crate) fn parse_evidence(text: &str) -> Result<EvidenceClass, String> {
    EvidenceClass::parse(text).ok_or_else(|| {
        format!(
            "unknown evidence class {text}; valid values: {}",
            names(ALL_EVIDENCE.iter().copied(), EvidenceClass::name)
        )
    })
}

pub(crate) fn parse_hex16(text: &str) -> Result<[u8; 16], String> {
    parse_hex(text)
}

pub(crate) fn parse_hex48(text: &str) -> Result<[u8; 48], String> {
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

pub(crate) fn hosted_error(message: &str) -> CliError {
    CliError::HostedEnrollment(message.to_owned())
}

#[cfg(test)]
mod tests;
