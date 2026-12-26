//! `ord verify` (Requirement 16): checks the whole repository offline.
//!
//! The design's seven steps (design.md, "CLI: verify"):
//!
//! 1. Open the Operation_Log with the Requirement 4 tail rules; a recovered
//!    tail is a warning, not a failure.
//! 2. Load every `.ord/signers/*` file; its Key_ID must equal its name.
//! 3. Device signers: M1's `verify_local_ops` over each signer's Operations.
//! 4. Agent signers: the run's Delegation verifies under a device key from
//!    step 2 and lasts at most 7 days, and each Operation names it, its run
//!    and its agent key, inside its window; then `verify_local_ops` with the
//!    agent key.
//! 5. The View chain, undo references and agent run structure.
//! 6. Every object reachable from any Operation's outputs is stored, hashes
//!    to its ID and decodes as its kind; unknown kinds are checked for their
//!    hash only and counted.
//! 7. The summary.
//!
//! Each step records the earliest Operation it finds failing; later steps
//! only look at Operations before that one. The result is the first failing
//! Operation in log order, with the reason of the first step that failed it
//! (Requirement 16.6). Positions count from 0, like the Operation_Log's frames.
//!
//! What this proves: the repository is internally consistent and every
//! Operation is signed by the listed keys. It doesn't prove that a listed
//! device key is yours; compare it with `ord who`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;

use clap::Args;

use pqvcs_kernel::crypto::{KeyId, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::identity::delegation_covers;
use pqvcs_kernel::log::{OpLogFile, ReadReport};
use pqvcs_kernel::record::{
    op_id, op_type, ActionRecord, ActionScope, ActionType, DelegationRecord, LocalOperationRecord,
    OpLogCheckpoint, PublicKeyFile, SignedHeader, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel::verify::{BorrowedLocalOp, Verifier};
use pqvcs_kernel::{DelegationError, KernelError};

pub use super::verify_output::{
    render, render_styled, summary_json, tail_warning, ObjectKindCounts,
};
use super::verify_repair::RepairDiagnosis;
use super::RunContext;
use super::{agent::uncovered_paths, verify_output::write_summary_json};
use crate::display::escape;
use crate::error::CliError;
use crate::git::colocate;
use crate::git::mapping::Mapping;
use crate::git::validate;
use crate::helpers::read_bounded;
use crate::json;
use crate::repo::{LockMode, Repo};
use crate::trust::TrustStore;
use crate::wc::tree::TreeCache;

/// Largest signer file read. A composite public key file is about 2.7 KB.
const MAX_SIGNER_FILE_LEN: u64 = 16 * 1024;
/// Largest Delegation file read. A composite Delegation is about 6 KB.
const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;

/// What kind of key a listed signer is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerKind {
    /// A Device_Key, from `.ord/signers/`.
    Device,
    /// An Agent_Key, from the Delegation of this Run_ID.
    Agent {
        /// The Run_ID.
        run: Vec<u8>,
    },
}

/// One signer of the verified Operation_Log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSigner {
    /// Its Key_ID.
    pub key_id: KeyId,
    /// Device or agent run.
    pub kind: SignerKind,
    /// The authorizing device Key_ID for an agent run, or `None` for a device signer.
    pub delegator: Option<KeyId>,
    /// Local human-readable label, if assigned.
    pub label: Option<String>,
    /// Whether this device signer (or, for an agent, its delegator) is locally trusted.
    pub trusted: bool,
}

/// What a passing `ord verify` checked (Requirement 16.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Operations checked.
    pub operations: u64,
    /// Each signer, in the order of its first Operation.
    pub signers: Vec<VerifiedSigner>,
    /// Distinct objects checked.
    pub objects: u64,
    /// Per-kind counts for decoded objects.
    pub object_counts: ObjectKindCounts,
    /// Of those, objects of a kind this build can't read, checked for their
    /// hash only (E11).
    pub not_decoded: u64,
    /// What scanning the Operation_Log found at its end.
    pub report: ReadReport,
}

/// Arguments of `ord verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Fail with exit code 1 if any verified device signer or agent delegator is not locally trusted.
    #[arg(long = "trusted-only")]
    pub trusted_only: bool,
    /// Evaluate only the repository-local trust store without loading the user-global key store.
    #[arg(long = "local-trust-only")]
    pub local_trust_only: bool,
    /// Salvage a verified operation-log prefix when a mid-file oplog frame is corrupt.
    #[arg(long)]
    pub repair: bool,
    /// Preview what `ord verify --repair` would do without modifying `.ord/` or the working copy.
    #[arg(short = 'n', long, requires = "repair")]
    pub dry_run: bool,
    /// Apply `ord verify --repair` without asking for interactive confirmation.
    #[arg(long, requires = "repair")]
    pub yes: bool,
    /// Also verify archived pre-checkpoint oplog prefixes under `.ord/oplog-archive/`.
    #[arg(long)]
    pub full: bool,
}

/// Checks the repository around the resolved context directory under the read
/// lock, without a Snapshot, and prints the summary (Requirement 16).
pub fn verify(args: &VerifyArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.repair {
        return super::verify_repair::repair(args, ctx);
    }
    let is_json = ctx.is_json();
    let repo = ctx.open_repo(LockMode::Read)?;
    let show_progress = !is_json && ctx.stderr_is_terminal();
    let summary = verify_repo_with_options(&repo, args.local_trust_only, args.full, &mut |step| {
        if show_progress {
            ctx.write_stderr_line(&format!("ord: {step}"));
        }
    })?;
    if let Some(warning) = tail_warning(&summary.report).filter(|_| !is_json) {
        ctx.write_warning(&warning);
    }
    if args.trusted_only {
        enforce_trusted_only(&summary)?;
    }
    if is_json {
        json::print_success_stream(ctx, "verify", |w| write_summary_json(w, &summary))?;
    } else {
        ctx.print_human(&render_styled(&summary, ctx.presentation().style()))?;
    }
    Ok(())
}

fn enforce_trusted_only(summary: &Summary) -> Result<(), CliError> {
    let mut seen = HashSet::new();
    let mut untrusted = Vec::new();
    for signer in &summary.signers {
        if signer.trusted {
            continue;
        }
        let id = match signer.kind {
            SignerKind::Device => signer.key_id,
            SignerKind::Agent { .. } => signer.delegator.unwrap_or(signer.key_id),
        };
        if seen.insert(id) {
            untrusted.push(hex::encode(id.as_bytes()));
        }
    }
    if !untrusted.is_empty() {
        return Err(CliError::UntrustedSigner { key_ids: untrusted });
    }
    Ok(())
}

/// Runs all verification checks and classifies whether a mid-file oplog
/// corruption can be safely salvaged. Strictly read-only.
pub(crate) fn diagnose_repo_with_len(
    repo: &Repo,
    oplog_len: u64,
    local_trust_only: bool,
) -> Result<RepairDiagnosis, CliError> {
    let mut v = Verify::new(repo);
    let OpenedLog {
        ops,
        report,
        corruption: corruption_info,
    } = v.open_log_with_prefix()?;
    let corrupted = corruption_info.is_some();
    let keys = v.load_signers(&ops, corrupted)?;
    let (signers, agent_delegations, _checkpoint) = v.check_signatures(&ops, &keys)?;
    v.check_chain(&ops);
    let walk = v.check_objects(&ops)?;
    v.check_agent_scopes(&ops, &agent_delegations)?;
    v.check_bridge(&ops, &walk)?;

    if let Some((position, reason)) = v.first {
        let last_op = ops.last().and_then(|last| {
            last.rec
                .outputs
                .first()
                .map(|view| (last.id.clone(), view.clone()))
        });
        return Ok(super::verify_repair::classify_failure(
            position,
            reason,
            corruption_info,
            oplog_len,
            to_u64(ops.len()),
            last_op,
        ));
    }

    Ok(RepairDiagnosis::Healthy(build_summary(
        repo,
        ops.len(),
        signers,
        walk,
        report,
        local_trust_only,
    )?))
}

fn build_summary(
    repo: &Repo,
    ops_len: usize,
    mut signers: Vec<VerifiedSigner>,
    walk: Walk,
    report: ReadReport,
    local_trust_only: bool,
) -> Result<Summary, CliError> {
    let global_store = if local_trust_only {
        None
    } else {
        Some(crate::keys::device_key_store()?)
    };
    let trust = TrustStore::load_merged(Some(repo), global_store.as_ref())?;
    for signer in &mut signers {
        let trust_key = match signer.kind {
            SignerKind::Device => signer.key_id,
            SignerKind::Agent { .. } => signer.delegator.unwrap_or(signer.key_id),
        };
        signer.trusted = trust.is_trusted(&trust_key);
        signer.label = trust
            .label(&signer.key_id)
            .or_else(|| signer.delegator.and_then(|d| trust.label(&d)))
            .map(str::to_owned);
    }
    let object_counts = ObjectKindCounts::from_kinds(walk.seen.values().map(|obj| obj.kind));
    Ok(Summary {
        operations: to_u64(ops_len),
        signers,
        objects: to_u64(walk.seen.len()),
        object_counts,
        not_decoded: walk.not_decoded,
        report,
    })
}

type CheckedSignatures = (
    Vec<VerifiedSigner>,
    HashMap<KeyId, DelegationRecord>,
    Option<OpLogCheckpoint>,
);

/// Runs the seven checks on `repo`. [`CliError::Verify`] names the first
/// failing Operation and the reason; other errors are I/O failures that
/// stopped the check.
pub fn verify_repo(repo: &Repo) -> Result<Summary, CliError> {
    verify_repo_with_options(repo, false, false, &mut |_| {})
}

/// Like [`verify_repo`], also verifying any archived pre-checkpoint oplog
/// prefixes under `.ord/oplog-archive/` (`ord verify --full`).
pub fn verify_repo_full(repo: &Repo) -> Result<Summary, CliError> {
    verify_repo_with_options(repo, false, true, &mut |_| {})
}

pub(crate) fn verify_repo_with_progress(
    repo: &Repo,
    local_trust_only: bool,
    progress: &mut dyn FnMut(&str),
) -> Result<Summary, CliError> {
    verify_repo_with_options(repo, local_trust_only, false, progress)
}

fn verify_repo_with_options(
    repo: &Repo,
    local_trust_only: bool,
    full: bool,
    progress: &mut dyn FnMut(&str),
) -> Result<Summary, CliError> {
    let mut v = Verify::new(repo);
    // Step 1.
    progress("verifying operation log...");
    let (ops, report, corrupted) = v.open_log()?;
    // Step 2.
    progress("loading signers...");
    let keys = v.load_signers(&ops, corrupted)?;
    // Steps 3 and 4.
    progress("verifying signatures...");
    let (signers, agent_delegations, checkpoint) = v.check_signatures(&ops, &keys)?;
    // Step 5.
    progress("verifying view chain...");
    v.check_chain(&ops);
    // Step 6.
    progress("verifying objects...");
    let walk = v.check_objects(&ops)?;
    // Agent delegation path-scope checks after objects are verified.
    v.check_agent_scopes(&ops, &agent_delegations)?;
    // The M3 bridge checks, after M2's object checks.
    progress("verifying git bridge...");
    v.check_bridge(&ops, &walk)?;
    // Optional full-history verification across archived pre-checkpoint prefixes.
    let mut verified_archived_ops: u64 = 0;
    if full
        && v.first.is_none()
        && let Some(cp) = checkpoint.as_ref()
    {
        progress("verifying archived oplog prefixes...");
        verified_archived_ops = archive::verify_archived_prefixes(&mut v, cp, &keys)?;
    }
    // Step 7.
    if let Some((position, reason)) = v.first {
        return Err(CliError::Verify {
            position: to_u64(position),
            reason,
        });
    }
    let mut summary = build_summary(repo, ops.len(), signers, walk, report, local_trust_only)?;
    summary.operations = summary.operations.saturating_add(verified_archived_ops);
    Ok(summary)
}

/// One decoded Operation.
struct Op {
    signed: SignedRecord<LocalOperationRecord>,
    header: SignedHeader,
    rec: LocalOperationRecord,
    id: ObjectId,
}

impl Op {
    fn is_agent(&self) -> bool {
        self.rec.delegation.is_some() || self.rec.agent_run.is_some()
    }
}

/// Decoded operation log prefix together with its read report and optional
/// `(corrupt_index, valid_prefix_bytes)` boundary.
struct OpenedLog {
    ops: Vec<Op>,
    report: ReadReport,
    corruption: Option<(u64, u64)>,
}

/// The signer files' keys by Key_ID, and why each Key_ID-named file that
/// gave no key was rejected.
#[derive(Default)]
struct SignerKeys {
    keys: HashMap<KeyId, PublicKey>,
    rejected: HashMap<KeyId, String>,
}

/// The state of one run of checks.
struct Verify<'a> {
    repo: &'a Repo,
    /// The first failing Operation found so far, and why.
    first: Option<(usize, String)>,
}

impl<'a> Verify<'a> {
    fn new(repo: &'a Repo) -> Self {
        Self { repo, first: None }
    }

    /// Notes a failure at `position` if it is earlier than any so far.
    fn fail(&mut self, position: usize, reason: impl Into<String>) {
        if self.first.as_ref().is_none_or(|(p, _)| position < *p) {
            self.first = Some((position, reason.into()));
        }
    }

    /// The positions later steps still need to check: those before the first failure.
    fn limit(&self, n: usize) -> usize {
        self.first.as_ref().map_or(n, |(p, _)| (*p).min(n))
    }

    /// Step 1: every Operation in the log's good prefix, decoded, with any
    /// corruption boundary registered without hiding earlier failures. The
    /// boolean is whether such a boundary is known.
    fn open_log(&mut self) -> Result<(Vec<Op>, ReadReport, bool), CliError> {
        let opened = self.open_log_with_prefix()?;
        Ok((opened.ops, opened.report, opened.corruption.is_some()))
    }

    /// Step 1 variant that also returns `(corrupt_index, valid_prefix_bytes)`
    /// when a mid-file oplog corruption boundary was encountered.
    fn open_log_with_prefix(&mut self) -> Result<OpenedLog, CliError> {
        let path = self.repo.dir().join("oplog");
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Err(verify_err(0, "the operation log is not a file")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(verify_err(0, "the operation log is missing"))
            }
            Err(e) => return Err(CliError::io(path.as_path(), e)),
        }
        let scan = OpLogFile::scan_read_only_prefix_decoded(&path)?;
        let report = scan.report().clone();
        let corruption = scan.corruption();
        let corruption_info = corruption.map(|idx| (idx, scan.valid_prefix_bytes()));
        let alg = self.repo.config().hash;
        let entries = scan.into_entries();
        let mut ops = Vec::with_capacity(entries.len());
        for entry in entries {
            let id = op_id(&entry.signed, alg);
            ops.push(Op {
                signed: entry.signed,
                header: entry.payload.header,
                rec: entry.payload.record,
                id,
            });
        }
        if let Some(index) = corruption {
            self.fail(
                usize::try_from(index).unwrap_or(usize::MAX),
                "the operation log frame is damaged or holds no operation",
            );
        } else if ops.is_empty() {
            self.fail(0, "the operation log has no init operation");
        }
        Ok(OpenedLog {
            ops,
            report,
            corruption: corruption_info,
        })
    }

    /// Step 2: each signer file's key, by Key_ID (Requirement 16.2). A bad
    /// file fails at the first Operation its name's Key_ID signed, or after
    /// the last Operation if none did. When log corruption already bounds the
    /// checked prefix, files no Operation before that boundary can use are not
    /// opened; a clean scan still validates every file.
    fn load_signers(&mut self, ops: &[Op], corrupted: bool) -> Result<SignerKeys, CliError> {
        let mut first_op: HashMap<KeyId, usize> = HashMap::new();
        for (position, op) in ops.iter().enumerate() {
            first_op.entry(op.rec.signer).or_insert(position);
        }
        let needed = corrupted.then(|| self.signer_keys_needed(ops));
        let dir = self.repo.dir().join("signers");
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(SignerKeys::default()),
            Err(e) => return Err(CliError::io(dir.as_path(), e)),
        };
        let mut signers = SignerKeys::default();
        for entry in entries {
            let entry = entry.map_err(|e| CliError::io(dir.as_path(), e))?;
            let name = entry.file_name();
            let shown = escape(name.as_encoded_bytes());
            let id = name
                .to_str()
                .filter(|s| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
                .and_then(|s| hex::decode(s).ok())
                .and_then(|b| KeyId::from_slice(&b));
            let at = id
                .and_then(|id| first_op.get(&id).copied())
                .unwrap_or(ops.len());
            let Some(id) = id else {
                self.fail(at, format!("signer file {shown}: its name is not a Key_ID"));
                continue;
            };
            if needed.as_ref().is_some_and(|needed| !needed.contains(&id)) {
                continue;
            }
            let path = entry.path();
            let reason = match read_bounded(&path, MAX_SIGNER_FILE_LEN) {
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    format!("signer file {shown} is too long")
                }
                Err(e) => format!("signer file {shown} can't be read: {e}"),
                Ok(bytes) => match PublicKeyFile::decode(&bytes) {
                    Ok(file) if file.key.key_id() == id => {
                        signers.keys.insert(id, file.key);
                        continue;
                    }
                    Ok(_) => format!("signer file {shown} holds a key with another Key_ID"),
                    Err(e) => format!("signer file {shown} doesn't decode: {e}"),
                },
            };
            self.fail(at, reason.clone());
            signers.rejected.insert(id, reason);
        }
        Ok(signers)
    }

    /// The signer files that can affect Operations in the readable prefix:
    /// each Operation signer's file, and the file of each key a run's
    /// Delegation names as its delegator.
    fn signer_keys_needed(&self, ops: &[Op]) -> HashSet<KeyId> {
        let mut needed = HashSet::new();
        let mut delegators: HashMap<Vec<u8>, Option<KeyId>> = HashMap::new();
        for op in ops {
            needed.insert(op.rec.signer);
            let Some(run) = op.rec.agent_run.as_ref() else {
                continue;
            };
            let delegator = delegators
                .entry(run.clone())
                .or_insert_with(|| self.delegation_delegator(run));
            if let Some(delegator) = *delegator {
                needed.insert(delegator);
            }
        }
        needed
    }

    /// The delegator named by `run`'s Delegation file when it decodes. Any
    /// problem is reported by the agent-delegation check instead.
    fn delegation_delegator(&self, run: &[u8]) -> Option<KeyId> {
        let run16 = <[u8; 16]>::try_from(run).ok()?;
        let path = self
            .repo
            .dir()
            .join("runs")
            .join(hex::encode(run16))
            .join("delegation");
        let bytes = read_bounded(&path, MAX_DELEGATION_FILE_LEN).ok()?;
        let stored = StoredRecord::decode(&bytes).ok()?;
        let signed = stored.to_signed::<DelegationRecord>().ok()?;
        signed.decode_record().ok().map(|record| record.delegator)
    }

    /// Steps 3 and 4: each signer's chain and signatures, and each agent
    /// signer's Delegation (Requirements 16.1 to 16.3).
    fn check_signatures(
        &mut self,
        ops: &[Op],
        keys: &SignerKeys,
    ) -> Result<CheckedSignatures, CliError> {
        let config = self.repo.config();
        let verifier = Verifier::new(config.profile, config.hash);

        let mut checkpoint: Option<OpLogCheckpoint> = None;
        let has_checkpoint = ops
            .first()
            .is_some_and(|op| op.rec.operation_type == op_type::CHECKPOINT);
        if has_checkpoint && let Some(first) = ops.first() {
            if !first.rec.inputs.is_empty() || first.rec.outputs.len() != 2 {
                self.fail(
                    0,
                    "checkpoint operation has the wrong number of inputs or outputs",
                );
            } else if first.is_agent() {
                self.fail(0, "checkpoint operation can't be signed by an agent key");
            } else if let Some(cp_id) = first.rec.outputs.get(1) {
                match decode_stored::<OpLogCheckpoint>(self.repo.store(), cp_id)? {
                    Ok(cp) => {
                        if first.rec.outputs.first() != Some(&cp.view) {
                            self.fail(0, "checkpoint view does not match operation output view");
                        } else {
                            checkpoint = Some(cp);
                        }
                    }
                    Err(reason) => self.fail(0, reason),
                }
            }
        }

        let start_idx = usize::from(has_checkpoint);
        let mut order: Vec<KeyId> = Vec::new();
        let mut groups: HashMap<KeyId, Vec<usize>> = HashMap::new();
        for (offset, op) in ops.iter().skip(start_idx).enumerate() {
            let position = offset.saturating_add(start_idx);
            let group = groups.entry(op.rec.signer).or_insert_with(|| {
                order.push(op.rec.signer);
                Vec::new()
            });
            group.push(position);
        }
        // Each key's role is fixed by its first Operation, the same rule as
        // below, so a later (possibly forged) Operation that claims agent
        // fields for a device key can't make that key an agent key; that
        // Operation fails at its own position instead.
        let agent_signers: HashSet<KeyId> = groups
            .iter()
            .filter(|(_, g)| {
                g.first()
                    .and_then(|&p| ops.get(p))
                    .is_some_and(Op::is_agent)
            })
            .map(|(k, _)| *k)
            .collect();

        enum Pass1Slot<'k> {
            Device {
                signer: KeyId,
                key: PublicKey,
            },
            AgentCandidate {
                signer: KeyId,
                first: usize,
                run: Vec<u8>,
                shown: String,
                signed: SignedRecord<DelegationRecord>,
                delegator: &'k PublicKey,
            },
        }

        // Pass 1a: validate signer metadata and load delegation files in signer order.
        let mut slots: Vec<Pass1Slot<'_>> = Vec::with_capacity(order.len());
        for &signer in &order {
            let Some(group) = groups.get(&signer) else {
                continue;
            };
            let Some((first, first_op)) = group.first().and_then(|&p| ops.get(p).map(|op| (p, op)))
            else {
                continue;
            };
            if first_op.is_agent() {
                if let Some((run, shown, signed, delegator)) =
                    self.load_agent_delegation_candidate(first, first_op, keys, &agent_signers)?
                {
                    slots.push(Pass1Slot::AgentCandidate {
                        signer,
                        first,
                        run,
                        shown,
                        signed,
                        delegator,
                    });
                }
            } else {
                let shown = hex::encode(signer.as_bytes());
                for &p in group {
                    if ops.get(p).is_some_and(Op::is_agent) {
                        self.fail(
                            p,
                            format!(
                                "device key {shown} signed an operation that names a delegation"
                            ),
                        );
                    }
                }
                match keys.keys.get(&signer) {
                    Some(key) => slots.push(Pass1Slot::Device {
                        signer,
                        key: key.clone(),
                    }),
                    None => {
                        self.fail(first, format!("no signer file for key {shown}"));
                    }
                }
            }
        }

        // Pass 1b: verify all candidate agent delegations in one parallel batch.
        let delegation_inputs: Vec<(&SignedRecord<DelegationRecord>, &PublicKey)> = slots
            .iter()
            .filter_map(|slot| match slot {
                Pass1Slot::AgentCandidate {
                    signed, delegator, ..
                } => Some((signed, *delegator)),
                Pass1Slot::Device { .. } => None,
            })
            .collect();
        let mut delegation_results = verifier
            .verify_delegations_batch(&delegation_inputs)
            .into_iter();

        // Pass 1c: run post-delegation scope/window checks and collect surviving chains in order.
        struct SurvivingChain<'o> {
            signer: KeyId,
            key: PublicKey,
            positions: Vec<usize>,
            borrowed_ops: Vec<BorrowedLocalOp<'o>>,
        }

        let mut signers = Vec::with_capacity(slots.len().saturating_add(1));
        let mut seen_device_signers: HashSet<KeyId> = HashSet::new();
        let mut agent_delegations = HashMap::new();
        let mut surviving_chains: Vec<SurvivingChain<'_>> =
            Vec::with_capacity(slots.len().saturating_add(1));

        // If position 0 is a CHECKPOINT, verify its device signature and previous head first.
        if has_checkpoint
            && let Some(cp_op) = ops.first()
            && !cp_op.is_agent()
        {
            let signer = cp_op.rec.signer;
            let shown = hex::encode(signer.as_bytes());
            match keys.keys.get(&signer) {
                Some(key) => {
                    surviving_chains.push(SurvivingChain {
                        signer,
                        key: key.clone(),
                        positions: vec![0],
                        borrowed_ops: vec![BorrowedLocalOp {
                            signed: &cp_op.signed,
                            header: &cp_op.header,
                            record: &cp_op.rec,
                        }],
                    });
                    if seen_device_signers.insert(signer) {
                        signers.push(VerifiedSigner {
                            key_id: signer,
                            kind: SignerKind::Device,
                            delegator: None,
                            label: None,
                            trusted: false,
                        });
                    }
                }
                None => {
                    self.fail(0, format!("no signer file for key {shown}"));
                }
            }
        }

        for slot in slots {
            match slot {
                Pass1Slot::Device { signer, key } => {
                    let Some(group) = groups.get(&signer) else {
                        continue;
                    };
                    let borrowed_ops = group
                        .iter()
                        .filter_map(|&p| {
                            ops.get(p).map(|op| BorrowedLocalOp {
                                signed: &op.signed,
                                header: &op.header,
                                record: &op.rec,
                            })
                        })
                        .collect();
                    surviving_chains.push(SurvivingChain {
                        signer,
                        key,
                        positions: group.clone(),
                        borrowed_ops,
                    });
                    if seen_device_signers.insert(signer) {
                        signers.push(VerifiedSigner {
                            key_id: signer,
                            kind: SignerKind::Device,
                            delegator: None,
                            label: None,
                            trusted: false,
                        });
                    }
                }
                Pass1Slot::AgentCandidate {
                    signer,
                    first,
                    run,
                    shown,
                    signed,
                    ..
                } => {
                    let Some(group) = groups.get(&signer) else {
                        let _ = delegation_results.next();
                        continue;
                    };
                    let record = match delegation_results.next() {
                        Some(Ok(record)) => record,
                        Some(Err(e)) => {
                            self.fail(
                                first,
                                format!("the delegation of agent run {shown} doesn't verify: {e}"),
                            );
                            continue;
                        }
                        None => continue,
                    };
                    let Some(key) = self.check_verified_agent_delegation(
                        ops, group, first, &run, &shown, &signed, &record,
                    ) else {
                        continue;
                    };
                    let delegator = record.delegator;
                    agent_delegations.insert(signer, record);
                    let borrowed_ops = group
                        .iter()
                        .filter_map(|&p| {
                            ops.get(p).map(|op| BorrowedLocalOp {
                                signed: &op.signed,
                                header: &op.header,
                                record: &op.rec,
                            })
                        })
                        .collect();
                    surviving_chains.push(SurvivingChain {
                        signer,
                        key,
                        positions: group.clone(),
                        borrowed_ops,
                    });
                    signers.push(VerifiedSigner {
                        key_id: signer,
                        kind: SignerKind::Agent { run },
                        delegator: Some(delegator),
                        label: None,
                        trusted: false,
                    });
                }
            }
        }

        // Pass 2: verify all surviving device and agent signer chains in one batched call.
        let op_batches: Vec<_> = surviving_chains
            .iter()
            .map(|chain| {
                let initial_head = checkpoint
                    .as_ref()
                    .and_then(|cp| cp.signer_head(&chain.signer));
                (chain.borrowed_ops.as_slice(), &chain.key, initial_head)
            })
            .collect();
        let batch_results = verifier.verify_local_ops_batches_decoded_with_heads(&op_batches);

        for (chain, result) in surviving_chains.iter().zip(batch_results) {
            if let Err((position, err)) = result {
                self.report_chain_failure(ops, &chain.positions, &chain.key, position, err);
            }
        }

        Ok((signers, agent_delegations, checkpoint))
    }

    /// Checks every agent-signed Operation's changed paths against its signed
    /// delegation's allow and deny patterns via [`delegation_covers`].
    fn check_agent_scopes(
        &mut self,
        ops: &[Op],
        agent_delegations: &HashMap<KeyId, DelegationRecord>,
    ) -> Result<(), CliError> {
        if agent_delegations.is_empty() {
            return Ok(());
        }
        let store = self.repo.store();
        let config = self.repo.config();
        let mut tree_cache = TreeCache::new(store);
        let mut views: HashMap<ObjectId, View> = HashMap::new();

        for (p, op) in ops.iter().enumerate().take(self.limit(ops.len())) {
            if !op.is_agent() {
                continue;
            }
            let Some(delegation) = agent_delegations.get(&op.rec.signer) else {
                continue;
            };
            let (Some(input_view_id), Some(output_view_id)) =
                (op.rec.inputs.first(), op.rec.outputs.first())
            else {
                continue;
            };
            let Some(before_view) = load_cached_view(store, input_view_id, &mut views)? else {
                continue;
            };
            let Some(after_view) = load_cached_view(store, output_view_id, &mut views)? else {
                continue;
            };

            let sync_revisions;
            let created_changes: &[ObjectId] = if matches!(
                op.rec.operation_type,
                op_type::GIT_IMPORT | op_type::GIT_EXPORT
            ) {
                if let Some(sync_id) = op.rec.outputs.get(1) {
                    if let Ok(sync) = decode_stored::<GitSyncRecord>(store, sync_id)? {
                        sync_revisions = sync.revisions;
                        sync_revisions.as_slice()
                    } else {
                        &[]
                    }
                } else {
                    &[]
                }
            } else {
                op.rec.outputs.get(1..).unwrap_or(&[])
            };

            let mut changed = BTreeSet::new();
            pqvcs_cli_core::ops::collect_operation_changed_paths(
                store,
                &mut tree_cache,
                Some(&before_view),
                &after_view,
                created_changes,
                &mut changed,
            )?;

            let paths: Vec<Vec<u8>> = changed.into_iter().collect();
            let action = ActionRecord {
                action_type: ActionType::Land,
                actor: op.rec.signer,
                device: delegation.workload.clone(),
                delegation: op.rec.delegation.clone(),
                agent_run: op.rec.agent_run.clone(),
                scope: ActionScope {
                    repository: config.repository.to_vec(),
                    paths: paths.clone(),
                },
                base: None,
                inputs: Vec::new(),
                outputs: Vec::new(),
                intent: None,
                client_time: op.rec.client_time,
            };
            match delegation_covers(delegation, &action, op.rec.client_time) {
                Ok(()) => {}
                Err(DelegationError::NotCovered { reason: "paths" }) => {
                    let offending: Vec<String> =
                        uncovered_paths(delegation, &config.repository, ActionType::Land, &paths)
                            .iter()
                            .map(|path| escape(path))
                            .collect();
                    self.fail(
                        p,
                        format!(
                            "agent operation touches path(s) outside its delegation scope: {}",
                            offending.join(", ")
                        ),
                    );
                    return Ok(());
                }
                Err(err) => {
                    self.fail(
                        p,
                        format!("agent operation is not covered by its delegation: {err}"),
                    );
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Step 5: the View chain, second inputs and agent runs (Requirement
    /// 16.4), and each Operation's shape (design.md, Data Models).
    fn check_chain(&mut self, ops: &[Op]) {
        let alg = self.repo.config().hash;
        let repository = self.repo.config().repository;
        let mut positions: HashMap<&ObjectId, usize> = HashMap::new();
        // Per Run_ID: started, ended, closed.
        let mut runs: HashMap<Vec<u8>, (bool, bool, bool)> = HashMap::new();
        let mut previous: Option<&Op> = None;
        for (k, op) in ops.iter().enumerate().take(self.limit(ops.len())) {
            if let Err(reason) = shape(op, k) {
                self.fail(k, reason);
                return;
            }
            let rec = &op.rec;
            if rec.repository != repository {
                self.fail(k, "the operation names another repository");
                return;
            }
            if let Some(id) = rec
                .inputs
                .iter()
                .chain(&rec.outputs)
                .find(|id| id.alg() != alg)
            {
                self.fail(
                    k,
                    format!("object {} uses another hash algorithm", id.render()),
                );
                return;
            }
            if let Some(prev) = previous
                && rec.inputs.first() != prev.rec.outputs.first()
            {
                self.fail(
                    k,
                    "the operation's input view is not the previous operation's view",
                );
                return;
            }
            let second = rec.inputs.get(1);
            let target = second
                .and_then(|s| positions.get(s))
                .and_then(|&p| ops.get(p));
            if second.is_some() && target.is_none() {
                self.fail(k, "the operation's second input names no earlier operation");
                return;
            }
            let target_run = target.filter(|t| t.rec.operation_type == op_type::RUN_START);
            match rec.operation_type {
                op_type::UNDO_RUN if target_run.is_none() => {
                    self.fail(k, "undo by agent run doesn't name a run start operation");
                    return;
                }
                op_type::STASH_POP | op_type::STASH_DROP
                    if !target.is_some_and(|t| t.rec.operation_type == op_type::STASH_PUSH) =>
                {
                    self.fail(k, "stash operation doesn't name an earlier stash push");
                    return;
                }
                op_type::RUN_CLOSED => {
                    let state = target_run
                        .and_then(|t| t.rec.agent_run.as_ref())
                        .and_then(|r| runs.get_mut(r));
                    match state {
                        Some(s) if !s.1 && !s.2 => s.2 = true,
                        _ => {
                            self.fail(k, "run closed doesn't name the start of an open agent run");
                            return;
                        }
                    }
                }
                op_type::RUN_START => {
                    let run = rec.agent_run.clone().unwrap_or_default();
                    if runs.insert(run, (true, false, false)).is_some() {
                        self.fail(k, "the agent run started twice");
                        return;
                    }
                }
                op_type::RUN_END => {
                    let state = rec.agent_run.as_ref().and_then(|r| runs.get_mut(r));
                    match state {
                        Some(s) if !s.1 && !s.2 => s.1 = true,
                        _ => {
                            self.fail(k, "run end for an agent run that isn't open");
                            return;
                        }
                    }
                }
                _ => {}
            }
            positions.insert(&op.id, k);
            previous = Some(op);
        }
    }

    /// Step 6: everything reachable from each Operation's outputs, in log
    /// order, so a bad object fails at the first Operation that reaches it
    /// (Requirement 16.5).
    fn check_objects(&mut self, ops: &[Op]) -> Result<Walk<'a>, CliError> {
        let mut walk = Walk::new(self.repo);
        for (k, op) in ops.iter().enumerate().take(self.limit(ops.len())) {
            let secondary = match op.rec.operation_type {
                op_type::GIT_IMPORT | op_type::GIT_EXPORT => Expect::GitSync,
                op_type::CHECKPOINT => Expect::OpLogCheckpoint,
                _ => Expect::Change,
            };
            let mut outputs = op.rec.outputs.iter();
            let roots = outputs
                .next()
                .map(|v| (v, Expect::View))
                .into_iter()
                .chain(outputs.map(|r| (r, secondary)));
            for (root, expect) in roots {
                if let Err(reason) = walk.walk(root, expect, k)? {
                    self.fail(k, reason);
                    return Ok(walk);
                }
            }
        }
        Ok(walk)
    }

    /// The M3 bridge checks (Requirement 15). The mapping is replayed in
    /// Operation_Log order, with each sync record's commits parents first, so
    /// a commit is checked against exactly the mappings held when it was added.
    fn check_bridge(&mut self, ops: &[Op], walk: &Walk) -> Result<(), CliError> {
        let mut expected_format = match colocate::read_config(self.repo) {
            Ok(Some(bridge)) => Some(bridge.object_format),
            Ok(None) => None,
            Err(CliError::GitData(msg)) => {
                self.fail(0, format!("bridge config is invalid: {msg}"));
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        let mut mapping = Mapping::empty();
        let mut claims: HashMap<GitId, ObjectId> = HashMap::new();
        let mut reachable_commits: HashMap<usize, Vec<&ObjectId>> = HashMap::new();
        for (position, commit_id) in &walk.git_commits {
            reachable_commits
                .entry(*position)
                .or_default()
                .push(commit_id);
        }
        let mut reachable_links: HashMap<usize, Vec<&ObjectId>> = HashMap::new();
        for (position, link_id) in &walk.git_links {
            reachable_links.entry(*position).or_default().push(link_id);
        }
        for (k, op) in ops.iter().enumerate().take(self.limit(ops.len())) {
            let mut in_sync: HashSet<&ObjectId> = HashSet::new();
            let sync_entries: Vec<(u64, &ObjectId)> = if op.rec.operation_type
                == op_type::CHECKPOINT
                && let Some(cp_id) = op.rec.outputs.get(1)
                && let Some(cp) = walk.checkpoints.get(cp_id)
            {
                cp.git_sync_entries.iter().map(|(t, id)| (*t, id)).collect()
            } else if matches!(
                op.rec.operation_type,
                op_type::GIT_IMPORT | op_type::GIT_EXPORT
            ) && let Some(sync_id) = op.rec.outputs.get(1)
            {
                vec![(op.rec.operation_type, sync_id)]
            } else {
                Vec::new()
            };
            for (sync_op_type, sync_id) in sync_entries {
                let Some(sync) = walk.git_syncs.get(sync_id) else {
                    self.fail(k, format!("missing object {}", sync_id.render()));
                    return Ok(());
                };
                if let Err(violation) = validate::check_object_format(
                    &mut expected_format,
                    sync.format,
                    format!("git sync record {}", sync_id.render()),
                ) {
                    self.fail(k, violation.to_string());
                    return Ok(());
                }
                let mut sync_git_ids = HashSet::with_capacity(sync.commits.len());
                let mut decoded_commits = Vec::with_capacity(sync.commits.len());
                for commit_id in &sync.commits {
                    let Some(commit) = walk.git_commit_records.get(commit_id) else {
                        self.fail(k, format!("missing object {}", commit_id.render()));
                        return Ok(());
                    };
                    sync_git_ids.insert(commit.id.clone());
                    in_sync.insert(commit_id);
                    decoded_commits.push(commit.clone());
                }
                if let Err(violation) =
                    validate::validate_sync_revisions(sync_op_type, sync, &decoded_commits)
                {
                    self.fail(k, violation.to_string());
                    return Ok(());
                }
                let expected_origin = validate::expected_origin(sync_op_type);
                for (commit_id, commit) in sync.commits.iter().zip(&decoded_commits) {
                    let Some(change) = walk.changes.get(&commit.revision) else {
                        self.fail(k, format!("missing object {}", commit.revision.render()));
                        return Ok(());
                    };
                    if let Err(violation) = validate::validate_commit_record(
                        commit_id,
                        commit,
                        &mut expected_format,
                        expected_origin,
                        change,
                        &mapping,
                        Some(&claims),
                        Some(&sync_git_ids),
                    ) {
                        self.fail(k, violation.to_string());
                        return Ok(());
                    }
                    claims.insert(commit.id.clone(), commit.revision.clone());
                    mapping.add_commit(commit_id, commit);
                }
            }
            if let Some(extra) = reachable_commits.get(&k) {
                for commit_id in extra {
                    if in_sync.contains(commit_id) {
                        continue;
                    }
                    let Some(commit) = walk.git_commit_records.get(*commit_id) else {
                        self.fail(k, format!("missing object {}", commit_id.render()));
                        return Ok(());
                    };
                    let Some(change) = walk.changes.get(&commit.revision) else {
                        self.fail(k, format!("missing object {}", commit.revision.render()));
                        return Ok(());
                    };
                    if let Err(violation) = validate::validate_commit_record(
                        commit_id,
                        commit,
                        &mut expected_format,
                        None,
                        change,
                        &mapping,
                        Some(&claims),
                        None,
                    ) {
                        self.fail(k, violation.to_string());
                        return Ok(());
                    }
                    claims.insert(commit.id.clone(), commit.revision.clone());
                }
            }
            if let Some(links) = reachable_links.get(&k) {
                for link_id in links {
                    let Some(link) = walk.git_link_records.get(*link_id) else {
                        self.fail(k, format!("missing object {}", link_id.render()));
                        return Ok(());
                    };
                    if let Err(violation) =
                        validate::validate_git_link(link_id, link, &mut expected_format)
                    {
                        self.fail(k, violation.to_string());
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }
}

/// Decodes one stored object, turning content or decode failures into verify
/// reasons and only filesystem failures into I/O errors.
fn decode_stored<T: Canonical>(
    store: &FsStore,
    id: &ObjectId,
) -> Result<Result<T, String>, CliError> {
    let shown = id.render();
    let bytes = match store.get(id) {
        Ok(bytes) => bytes,
        Err(KernelError::NotFound(_)) => return Ok(Err(format!("missing object {shown}"))),
        Err(KernelError::Integrity(_)) => {
            return Ok(Err(format!("object {shown} doesn't hash to its ID")))
        }
        Err(KernelError::Io(e)) => return Err(CliError::io(store.object_path(id), e)),
        Err(e) => return Err(e.into()),
    };
    Ok(T::decode(&bytes).map_err(|e| format!("object {shown} doesn't decode: {e}")))
}

fn load_cached_view(
    store: &FsStore,
    view_id: &ObjectId,
    cache: &mut HashMap<ObjectId, View>,
) -> Result<Option<View>, CliError> {
    if let Some(view) = cache.get(view_id) {
        return Ok(Some(view.clone()));
    }
    let Ok(view) = decode_stored::<View>(store, view_id)? else {
        return Ok(None);
    };
    cache.insert(view_id.clone(), view.clone());
    Ok(Some(view))
}
/// The type's inputs, outputs and signer kind (design.md, Data Models,
/// "Operation"). Init is first and only first.
fn shape(op: &Op, position: usize) -> Result<(), String> {
    let rec = &op.rec;
    let t = rec.operation_type;
    // (inputs, (min_created, max_created), signer: Some(true) agent only, Some(false) device only)
    let (inputs, (min_created, max_created), agent): (usize, (usize, Option<usize>), Option<bool>) =
        match t {
            op_type::INIT | op_type::CHECKPOINT => (0, (1, Some(1)), Some(false)),
            op_type::SNAPSHOT
            | op_type::RESTORE
            | op_type::RESCUE
            | op_type::GIT_IMPORT
            | op_type::GIT_EXPORT
            | op_type::SWITCH => (1, (1, Some(1)), None),
            op_type::SAVE | op_type::STASH_PUSH => (1, (2, Some(2)), None),
            op_type::UNDO | op_type::OP_RESTORE | op_type::STASH_DROP => (2, (0, Some(0)), None),
            op_type::RUN_START | op_type::RUN_END => (1, (0, Some(0)), Some(true)),
            op_type::UNDO_RUN | op_type::UNDO_SELECTIVE | op_type::STASH_POP => {
                (2, (1, Some(1)), None)
            }
            op_type::RUN_CLOSED => (2, (0, Some(1)), Some(false)),
            op_type::REBASE | op_type::MERGE | op_type::DUPLICATE => (1, (1, None), None),
            op_type::TAG | op_type::BRANCH => (1, (0, Some(0)), None),
            op_type::WORKSPACE => (1, (0, Some(1)), None),
            _ => return Err(format!("unknown operation type {t}")),
        };
    let is_base = matches!(t, op_type::INIT | op_type::CHECKPOINT);
    if (position == 0) != is_base {
        return Err("init or checkpoint must be the first operation, and only the first".into());
    }
    if rec.inputs.len() != inputs {
        return Err(format!("operation type {t} has the wrong number of inputs"));
    }
    let n_created = rec.outputs.len().checked_sub(1);
    if !n_created.is_some_and(|n| n >= min_created && max_created.is_none_or(|m| n <= m)) {
        return Err(format!(
            "operation type {t} has the wrong number of outputs"
        ));
    }
    if op.rec.delegation.is_some() != op.rec.agent_run.is_some() {
        return Err("an operation names a delegation or an agent run, but not both".into());
    }
    if agent.is_some_and(|a| a != op.is_agent()) {
        return Err(format!(
            "operation type {t} can't be signed by this kind of key"
        ));
    }
    let same_view = matches!(
        t,
        op_type::RUN_START
            | op_type::RUN_END
            | op_type::RESCUE
            | op_type::GIT_EXPORT
            | op_type::STASH_DROP
    );
    if same_view && rec.inputs.first() != rec.outputs.first() {
        return Err(format!("operation type {t} must keep the view unchanged"));
    }
    Ok(())
}

mod archive;
mod signatures;
mod walk;
use walk::{Expect, Walk};

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn verify_err(position: usize, reason: impl Into<String>) -> CliError {
    CliError::Verify {
        position: to_u64(position),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests;
