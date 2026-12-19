//! `ord save [-m M] [--include P...] [--allow-empty]` (Requirements 11.1 to
//! 11.3).

use std::env;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{check_entry_name, Change, ChangeId, Tree, View};
use pqvcs_kernel::record::{
    op_type, sign_warrant, warrant_object_id, ActionRecord, ActionScope, ActionType,
    AgentChangeWarrant, SignedRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::display::escape;
use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::proof::{self, AuthorityScope, CaptureInput};
use crate::repo::{LockMode, Repo};
use crate::wc::portable::{fold_key, is_hfs_repository_alias};
use crate::wc::scan::SnapshotReport;

/// Arguments of `ord save`.
#[derive(Debug, Args)]
pub struct SaveArgs {
    /// The description of the saved change.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    /// Add these files whatever their size.
    #[arg(long, num_args = 1..)]
    pub include: Vec<PathBuf>,
    /// Save even when nothing changed.
    #[arg(long)]
    pub allow_empty: bool,
}

/// Describes the working-copy change and starts a new one.
pub fn save(args: &SaveArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let include = paths_for_repo(&repo, &cwd, &args.include)?;
    let proof_path = match &signer {
        crate::keys::Signer::Agent { .. } => {
            let intent = args.message.as_deref().unwrap_or("").as_bytes();
            let captured = proof::capture_working_copy(
                &repo,
                &idx,
                &include,
                CaptureInput {
                    authority: AuthorityScope {
                        authority_domain: repo.config().repository,
                        authority_journal_id: repo.config().repository,
                        target_log_id: repo.config().repository,
                    },
                    signer: &signer,
                    intent,
                },
            )
            .map_err(|error| match error {
                proof::ProofSnapshotError::Cli(error) => error,
                error => CliError::Proof(error.to_string()),
            })?;
            Some(create_agent_proof(
                &repo,
                &signer,
                &key_store,
                &captured.snapshot,
            )?)
        }
        crate::keys::Signer::Device(_) => None,
    };
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &include)?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "save needs the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    let current = load_change(&repo, &view.working_copy)?;
    let parent_tree = match current.parents.first() {
        Some(parent) => Some(load_change(&repo, parent)?.tree),
        None => None,
    };
    let unchanged = match parent_tree {
        Some(tree) => current.tree == tree,
        None => current.tree == empty_tree_id(&repo)?,
    };
    if unchanged && !args.allow_empty {
        return Err(CliError::NothingToSave);
    }

    let description = args.message.as_deref().unwrap_or("").as_bytes().to_vec();
    let recorded = record_save_commit(
        &repo,
        &mut idx,
        &signer,
        &view,
        &view.working_copy,
        &current,
        &description,
    )?;
    let op = recorded.op;

    let mut text = format!("saved {}", current.id.render());
    if !description.is_empty() {
        text.push_str(": ");
        text.push_str(&escape(&description));
    }
    if let Some(path) = proof_path {
        text.push_str("\nproof ");
        text.push_str(&path.display().to_string());
    }
    text.push('\n');
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Creates the exact device warrant and delegated action attachment for one
/// agent save, then stores both signed records in the ordinary object store.
fn create_agent_proof(
    repo: &Repo,
    signer: &crate::keys::Signer,
    key_store: &KeyStore,
    snapshot: &proof::ProofSnapshot,
) -> Result<PathBuf, CliError> {
    let crate::keys::Signer::Agent {
        key: agent_key,
        delegation,
        delegation_id,
        run,
    } = signer
    else {
        return Err(KernelError::InvalidParams("agent proof requires an agent signer").into());
    };
    let mut notice = io::stderr();
    let device = crate::keys::device_signer(repo, key_store, &mut notice)?;
    let crate::keys::Signer::Device(device_key) = device else {
        return Err(KernelError::InvalidParams("device_signer returned an agent").into());
    };
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let now = SystemClock.now();
    if now >= delegation_record.expiry {
        return Err(CliError::AgentWindow);
    }
    let nonce = ChangeId::random()?.0.to_vec();
    let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
    let id = |digest: &[u8]| ObjectId::from_digest(HashAlgorithm::Sha384, digest);
    let policy_bytes = b"pqvcs/local-agent-policy/v1\nallow=Land\n";
    let policy_digest = pqvcs_server_core::change_proof::canonical_policy_digest(policy_bytes);
    let target = if snapshot.repository.git.branch.is_empty() {
        b"local".to_vec()
    } else {
        snapshot.repository.git.branch.clone()
    };
    let proposal_id = id(&snapshot.proposal.proposal_digest)?;
    let warrant_record = AgentChangeWarrant {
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
        previous_revision: id(&snapshot.repository.previous_revision)?,
        previous_tree: id(&snapshot.repository.previous_tree)?,
        proposal: proposal_id.clone(),
        policy_digest: id(&policy_digest)?,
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
    let signed_warrant = sign_warrant(&warrant_record, &device_key, repo.config().profile)?;
    let warrant_object = warrant_object_id(&signed_warrant, HashAlgorithm::Sha384);
    let action = ActionRecord {
        action_type: ActionType::Land,
        actor: agent_key.key_id(),
        device: delegation_record.workload,
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run.to_vec()),
        scope: ActionScope {
            repository: repo.config().repository.to_vec(),
            paths: snapshot.proposal.paths.clone(),
        },
        base: None,
        inputs: snapshot
            .proposal
            .input_object_ids
            .iter()
            .map(|digest| id(digest))
            .collect::<Result<Vec<_>, _>>()?,
        outputs: snapshot
            .proposal
            .output_object_ids
            .iter()
            .map(|digest| id(digest))
            .collect::<Result<Vec<_>, _>>()?,
        intent: Some(warrant_object.clone()),
        client_time: now,
    };
    let signed_action = SignedRecord::sign(&action, agent_key, repo.config().profile)?;
    let policy_id: [u8; 48] = repo
        .config()
        .hash
        .digest(&repo.config().repository)
        .try_into()
        .map_err(|_| KernelError::InvalidParams("proof policy ID must be SHA-384"))?;
    let policy = proof::capture_policy(proof::PolicyEvidenceInput {
        policy_id,
        epoch: 0,
        version: 1,
        bytes: policy_bytes,
        evidence_object_id: None,
        rule_decisions: &[],
    })
    .map_err(|error| CliError::Proof(error.to_string()))?;
    let warrant = proof::capture_warrant(&signed_warrant)
        .map_err(|error| CliError::Proof(error.to_string()))?;
    proof::validate_warrant_binding(&warrant, &snapshot.repository, &snapshot.proposal, &policy)
        .map_err(|error| CliError::Proof(error.to_string()))?;
    let _authorization = proof::capture_authorization(
        &snapshot.proposal,
        proof::AuthorizationEvidenceInput {
            action: &signed_action,
            signer,
            profile: repo.config().profile,
            decision: proof::AuthorizationDecision::Allow,
            reasons: &[proof::AuthorizationReason {
                code: b"ACW_EXACT_MATCH".to_vec(),
                path: None,
                rule: b"local-agent-policy/v1".to_vec(),
            }],
        },
    )
    .map_err(|error| CliError::Proof(error.to_string()))?;
    // Store the validated device-signed ACW before the save records its
    // reference in the agent authorization evidence.
    repo.store().put(&signed_warrant.payload)?;
    Ok(repo.store().object_path(&warrant_object))
}

/// Result of recording a save commit shared by `ord save` and `ord proof create`.
pub(super) struct RecordedSave {
    /// The recorded `op_type::SAVE` operation ID.
    pub(super) op: ObjectId,
    /// The logical timestamp used for the saved change.
    pub(super) now: u64,
}

/// Records the described save change, advances the resolved attached branch
/// (or `main`), and appends `op_type::SAVE`.
pub(super) fn record_save_commit(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &crate::keys::Signer,
    view: &View,
    base_revision: &ObjectId,
    current: &Change,
    description: &[u8],
) -> Result<RecordedSave, CliError> {
    let now = SystemClock.now();
    let described_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![base_revision.clone()],
        tree: current.tree.clone(),
        description: description.to_vec(),
        time: now,
    };
    let described = repo.store().put(&described_change.encode()?)?;
    record_saved_revision(repo, idx, signer, view, &described, &described_change, now)
}

/// Advances the resolved attached branch (or `main`) to an already-persisted
/// revision, creates the next working-copy change, and appends `op_type::SAVE`.
pub(super) fn record_saved_revision(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &crate::keys::Signer,
    view: &View,
    saved_revision: &ObjectId,
    saved_change: &Change,
    now: u64,
) -> Result<RecordedSave, CliError> {
    let attached = attached_sync_point_branch(repo, idx)?;
    let batch = repo.store().batch();
    let next_change = Change {
        id: ChangeId::random()?,
        parents: vec![saved_revision.clone()],
        predecessors: Vec::new(),
        tree: saved_change.tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next = batch.put(&next_change.encode()?)?;

    let branch = branch_to_move(view, saved_change.parents.first(), attached.as_deref());
    let mut branches = view.branches().to_vec();
    if let Some(branch) = branch {
        branches.retain(|(name, _)| name.as_slice() != branch.as_slice());
        branches.push((branch, saved_revision.clone()));
    }
    let next_view = View::new(next.clone(), branches)?;
    batch.put(&next_view.encode()?)?;
    batch.finish()?;
    let op = record(
        repo,
        idx,
        signer,
        op_type::SAVE,
        &next_view,
        &[saved_revision.clone(), next],
        None,
    )?;
    Ok(RecordedSave { op, now })
}

pub(crate) fn attached_sync_point_branch(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<Option<Vec<u8>>, CliError> {
    if !crate::git::colocate::is_colocated(repo) {
        return Ok(None);
    }
    let Some(sync_id) = idx.git_syncs().last() else {
        return Ok(None);
    };
    let sync = GitSyncRecord::decode(&repo.store().get(sync_id)?).map_err(KernelError::from)?;
    let HeadState::Attached(head) = sync.head else {
        return Ok(None);
    };
    let Some(branch) = head.strip_prefix(b"refs/heads/") else {
        return Ok(None);
    };
    if branch.is_empty() || branch == b"main" {
        Ok(None)
    } else {
        Ok(Some(branch.to_vec()))
    }
}

pub(crate) fn branch_to_move(
    view: &View,
    parent: Option<&ObjectId>,
    attached: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let follows = |branch: &[u8]| match view.branch(branch) {
        None => true,
        Some(tip) => Some(tip) == parent,
    };
    if let Some(branch) = attached {
        if view.branch(branch).is_some_and(|tip| Some(tip) == parent) {
            return Some(branch.to_vec());
        }
    }
    if follows(b"main") {
        Some(b"main".to_vec())
    } else {
        None
    }
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn empty_tree_id(repo: &Repo) -> Result<ObjectId, CliError> {
    let empty = Tree::empty().encode()?;
    Ok(ObjectId::of_encoded(repo.config().hash, &empty))
}

/// The short form errors print for an Operation ID.
pub(super) fn id_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

/// Prints a Snapshot's warnings on standard error. Printing is best-effort,
/// as it is for warnings everywhere else in the CLI.
pub(crate) fn print_snapshot_warnings(report: &SnapshotReport) {
    for warning in &report.warnings {
        eprintln!("ord: warning: {warning}");
    }
}

/// Writes command output to standard output as one operation.
pub(crate) fn write_stdout(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })
}

/// Converts user paths to repository-relative, `/`-separated byte paths.
/// Relative paths start at the command's working directory; `.` components
/// are removed and `..` components are resolved lexically without leaving
/// the repository. An empty result names the repository root.
pub(crate) fn paths_for_repo(
    repo: &Repo,
    cwd: &Path,
    paths: &[PathBuf],
) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|path| path_for_repo(repo, cwd, path))
        .collect()
}

fn path_for_repo(repo: &Repo, cwd: &Path, path: &Path) -> Result<Vec<u8>, CliError> {
    let case_insensitive = repo.config().case_insensitive;
    let mut parts = Vec::new();
    if path.is_absolute() {
        let rel = strip_repo_prefix(path, repo.root(), case_insensitive).ok_or(
            CliError::Kernel(KernelError::InvalidParams("path is outside the repository")),
        )?;
        add_components(rel, &mut parts)?;
    } else {
        let cwd_rel = strip_repo_prefix(cwd, repo.root(), case_insensitive).ok_or(
            CliError::Kernel(KernelError::InvalidParams("path is outside the repository")),
        )?;
        add_components(cwd_rel, &mut parts)?;
        add_components(path, &mut parts)?;
    }
    let mut out = Vec::new();
    for part in parts {
        if !out.is_empty() {
            out.push(b'/');
        }
        out.extend_from_slice(&part);
    }
    Ok(out)
}

fn strip_repo_prefix<'a>(path: &'a Path, root: &Path, case_insensitive: bool) -> Option<&'a Path> {
    if let Ok(rel) = path.strip_prefix(root) {
        return Some(rel);
    }
    if !case_insensitive {
        return None;
    }
    let mut root_comps = root.components();
    let mut path_comps = path.components();
    let mut candidate_root = PathBuf::new();
    for rc in &mut root_comps {
        let pc = path_comps.next()?;
        if !component_eq_ci(rc, pc) {
            return None;
        }
        candidate_root.push(pc.as_os_str());
    }
    let canon_root = std::fs::canonicalize(root).ok()?;
    let canon_candidate = std::fs::canonicalize(&candidate_root).ok()?;
    if canon_candidate != canon_root {
        return None;
    }
    Some(path_comps.as_path())
}

fn component_eq_ci(a: Component<'_>, b: Component<'_>) -> bool {
    match (a, b) {
        (Component::RootDir, Component::RootDir)
        | (Component::CurDir, Component::CurDir)
        | (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(a), Component::Normal(b)) => os_eq_ci(a, b),
        (Component::Prefix(a), Component::Prefix(b)) => os_eq_ci(a.as_os_str(), b.as_os_str()),
        _ => false,
    }
}

fn os_eq_ci(a: &OsStr, b: &OsStr) -> bool {
    match (os_bytes(a), os_bytes(b)) {
        (Some(a), Some(b)) => fold_key(&a) == fold_key(&b),
        _ => a == b,
    }
}

fn add_components(path: &Path, parts: &mut Vec<Vec<u8>>) -> Result<(), CliError> {
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                let bytes = os_bytes(name).ok_or(CliError::Kernel(KernelError::InvalidParams(
                    "path is not valid Unicode on this platform",
                )))?;
                if check_entry_name(&bytes).is_err() {
                    return Err(CliError::Kernel(KernelError::InvalidParams(
                        "path contains a name a tree cannot hold",
                    )));
                }
                if is_hfs_repository_alias(&bytes) {
                    return Err(KernelError::InvalidParams(
                        "path contains a repository directory alias",
                    )
                    .into());
                }
                parts.push(bytes);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(CliError::Kernel(KernelError::InvalidParams(
                        "path is outside the repository",
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CliError::Kernel(KernelError::InvalidParams(
                    "path is outside the repository",
                )));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_repo_prefix_verifies_root_identity() {
        let f = crate::ops::test_support::fixture();
        let base = f.repo.root();
        let repo_root = base.join("Repo");
        std::fs::create_dir(&repo_root).unwrap();

        let same_case = repo_root.join("a.txt");
        assert_eq!(
            strip_repo_prefix(&same_case, &repo_root, false),
            Some(Path::new("a.txt"))
        );

        let other_case_root = base.join("repo");
        let other_case_file = other_case_root.join("a.txt");
        let same_dir = std::fs::canonicalize(&other_case_root)
            .ok()
            .zip(std::fs::canonicalize(&repo_root).ok())
            .is_some_and(|(a, b)| a == b);
        if same_dir {
            assert_eq!(
                strip_repo_prefix(&other_case_file, &repo_root, true),
                Some(Path::new("a.txt"))
            );
            assert_eq!(strip_repo_prefix(&other_case_file, &repo_root, false), None);
        } else {
            std::fs::create_dir(&other_case_root).unwrap();
            assert_eq!(strip_repo_prefix(&other_case_root, &repo_root, true), None);
            assert_eq!(strip_repo_prefix(&other_case_file, &repo_root, true), None);
        }
    }

    fn branch_view(entries: &[(&[u8], u8)]) -> View {
        use pqvcs_kernel::hash::HashAlgorithm;

        let id = |tag: u8| ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag]);
        let branches = entries
            .iter()
            .map(|(name, tag)| (name.to_vec(), id(*tag)))
            .collect();
        View::new(id(99), branches).unwrap()
    }

    fn branch_id(tag: u8) -> ObjectId {
        use pqvcs_kernel::hash::HashAlgorithm;

        ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag])
    }

    #[test]
    fn save_prefers_an_attached_branch_at_the_parent() {
        let view = branch_view(&[(b"main", 1), (b"topic", 1)]);
        assert_eq!(
            branch_to_move(&view, Some(&branch_id(1)), Some(b"topic")),
            Some(b"topic".to_vec())
        );
    }

    #[test]
    fn save_falls_back_to_main_when_the_attached_branch_is_not_at_the_parent() {
        let view = branch_view(&[(b"main", 1), (b"topic", 2)]);
        assert_eq!(
            branch_to_move(&view, Some(&branch_id(1)), Some(b"topic")),
            Some(b"main".to_vec())
        );
    }

    #[test]
    fn save_keeps_the_m2_main_rule_without_an_attached_branch_at_the_parent() {
        let view = branch_view(&[(b"main", 1)]);
        assert_eq!(
            branch_to_move(&view, Some(&branch_id(1)), None),
            Some(b"main".to_vec())
        );
        assert_eq!(branch_to_move(&view, Some(&branch_id(2)), None), None);
        assert_eq!(
            branch_to_move(&view, Some(&branch_id(1)), Some(b"topic")),
            Some(b"main".to_vec())
        );
    }
}
