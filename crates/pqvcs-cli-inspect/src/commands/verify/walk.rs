//! Bounded parallel single-pass reachability walk for `ord verify`.

use std::collections::HashMap;

use pqvcs_kernel::git::{GitCommitRecord, GitLink, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::object::{inspect_object, ChildExpect, InspectedObject, ObjectKind};
use pqvcs_kernel::record::OpLogCheckpoint;
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::repo::Repo;

/// What a reference must point at. Tree entries and Conflict sides may
/// point at any kind, unknown ones included (Requirement 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Expect {
    View,
    Change,
    Tree,
    Chunk { len: u64 },
    GitSync,
    GitCommit,
    OpLogCheckpoint,
    Any,
}

impl Expect {
    fn allows(self, kind: Option<ObjectKind>) -> bool {
        match self {
            Self::View => kind == Some(ObjectKind::View),
            Self::Change => kind == Some(ObjectKind::Change),
            Self::Tree => kind == Some(ObjectKind::Tree),
            Self::Chunk { .. } => kind == Some(ObjectKind::Chunk),
            Self::GitSync => kind == Some(ObjectKind::GitSync),
            Self::GitCommit => kind == Some(ObjectKind::GitCommit),
            Self::OpLogCheckpoint => kind == Some(ObjectKind::OpLogCheckpoint),
            Self::Any => true,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::View => "a view",
            Self::Change => "a revision",
            Self::Tree => "a tree",
            Self::Chunk { .. } => "a chunk",
            Self::GitSync => "a git sync record",
            Self::GitCommit => "a git commit record",
            Self::OpLogCheckpoint => "an oplog checkpoint",
            Self::Any => "an object",
        }
    }

    fn chunk_len(self) -> Option<u64> {
        match self {
            Self::Chunk { len } => Some(len),
            _ => None,
        }
    }
}

impl From<ChildExpect> for Expect {
    fn from(expect: ChildExpect) -> Self {
        match expect {
            ChildExpect::View => Self::View,
            ChildExpect::Change => Self::Change,
            ChildExpect::Tree => Self::Tree,
            ChildExpect::Chunk { len } => Self::Chunk { len },
            ChildExpect::GitSync => Self::GitSync,
            ChildExpect::GitCommit => Self::GitCommit,
            ChildExpect::Any => Self::Any,
        }
    }
}

/// Minimum number of unseen objects in a frontier batch before spawning
/// scoped worker threads.
const PARALLEL_OBJECT_THRESHOLD: usize = 4;
/// Upper bound on concurrent object-verification workers so simultaneous
/// in-flight reads of large chunks (up to 16 MiB) stay within predictable
/// memory limits.
const MAX_OBJECT_VERIFY_WORKERS: usize = 8;
/// Maximum number of distinct unseen objects verified in one frontier batch.
const OBJECT_VERIFY_BATCH_SIZE: usize = 64;

#[derive(Debug, Clone, Copy)]
pub(super) struct SeenObject {
    pub(super) kind: Option<ObjectKind>,
    chunk_len: Option<u64>,
}

enum RetainedObject {
    GitSync(GitSyncRecord),
    GitCommit(GitCommitRecord),
    GitLink(GitLink),
    Change(Change),
    OpLogCheckpoint(OpLogCheckpoint),
}

struct InspectedEntry {
    kind: Option<ObjectKind>,
    chunk_len: Option<u64>,
    children: Result<Vec<(ObjectId, Expect)>, String>,
    retained: Option<RetainedObject>,
}

type FetchOutcome = Result<Result<InspectedEntry, String>, CliError>;

/// The reachability walk's memory: every object checked, with its kind
/// (`None` for an unknown kind), decoded chunk length, and retained bridge
/// records/changes so `check_bridge` needs no extra disk reads.
pub(super) struct Walk<'a> {
    repo: &'a Repo,
    pub(super) seen: HashMap<ObjectId, SeenObject>,
    pub(super) not_decoded: u64,
    pub(super) git_commits: Vec<(usize, ObjectId)>,
    pub(super) git_links: Vec<(usize, ObjectId)>,
    pub(super) git_syncs: HashMap<ObjectId, GitSyncRecord>,
    pub(super) git_commit_records: HashMap<ObjectId, GitCommitRecord>,
    pub(super) git_link_records: HashMap<ObjectId, GitLink>,
    pub(super) changes: HashMap<ObjectId, Change>,
    pub(super) checkpoints: HashMap<ObjectId, OpLogCheckpoint>,
}

impl<'a> Walk<'a> {
    pub(super) fn new(repo: &'a Repo) -> Self {
        Self {
            repo,
            seen: HashMap::new(),
            not_decoded: 0,
            git_commits: Vec::new(),
            git_links: Vec::new(),
            git_syncs: HashMap::new(),
            git_commit_records: HashMap::new(),
            git_link_records: HashMap::new(),
            changes: HashMap::new(),
            checkpoints: HashMap::new(),
        }
    }

    /// Checks `root` and everything it reaches that wasn't checked before.
    /// The inner error is the failure reason; the outer one an I/O failure.
    pub(super) fn walk(
        &mut self,
        root: &ObjectId,
        expect: Expect,
        position: usize,
    ) -> Result<Result<(), String>, CliError> {
        let alg = self.repo.config().hash;
        let store = self.repo.store();
        // An explicit stack: a hostile repository can nest Trees deeply.
        let mut stack = vec![(root.clone(), expect)];
        let mut pending: Vec<(ObjectId, Expect)> = Vec::new();
        let mut to_fetch: Vec<ObjectId> = Vec::new();
        let mut fetch_index: HashMap<ObjectId, usize> = HashMap::new();

        while !stack.is_empty() {
            pending.clear();
            to_fetch.clear();
            fetch_index.clear();

            while to_fetch.len() < OBJECT_VERIFY_BATCH_SIZE {
                let Some((id, expect)) = stack.pop() else {
                    break;
                };
                if id.alg() != alg {
                    pending.push((id, expect));
                    break;
                }
                if let Some(seen) = self.seen.get(&id).copied() {
                    if check_seen(&id, expect, seen).is_err() {
                        pending.push((id, expect));
                        break;
                    }
                    continue;
                }
                if !fetch_index.contains_key(&id) {
                    let idx = to_fetch.len();
                    fetch_index.insert(id.clone(), idx);
                    to_fetch.push(id.clone());
                }
                pending.push((id, expect));
            }

            if pending.is_empty() {
                continue;
            }

            let mut fetched = fetch_and_inspect_batch(store, &to_fetch);

            for (id, expect) in pending.drain(..) {
                if id.alg() != alg {
                    return Ok(Err(format!(
                        "object {} uses another hash algorithm",
                        id.render()
                    )));
                }
                if let Some(seen) = self.seen.get(&id).copied() {
                    if let Err(reason) = check_seen(&id, expect, seen) {
                        return Ok(Err(reason));
                    }
                    continue;
                }
                let outcome = fetch_index
                    .get(&id)
                    .copied()
                    .and_then(|idx| fetched.get_mut(idx))
                    .and_then(Option::take);
                let Some(outcome) = outcome else {
                    return Ok(Err(format!("missing object {}", id.render())));
                };
                let entry = match outcome? {
                    Ok(entry) => entry,
                    Err(reason) => return Ok(Err(reason)),
                };
                let seen = SeenObject {
                    kind: entry.kind,
                    chunk_len: entry.chunk_len,
                };
                if let Err(reason) = check_seen(&id, expect, seen) {
                    return Ok(Err(reason));
                }
                let children = match entry.children {
                    Ok(children) => children,
                    Err(reason) => return Ok(Err(format!("object {} {reason}", id.render()))),
                };
                if entry.kind.is_none() {
                    self.not_decoded = self.not_decoded.saturating_add(1);
                }
                if entry.kind == Some(ObjectKind::GitCommit) {
                    self.git_commits.push((position, id.clone()));
                }
                if entry.kind == Some(ObjectKind::GitLink) {
                    self.git_links.push((position, id.clone()));
                }
                if let Some(retained) = entry.retained {
                    match retained {
                        RetainedObject::GitSync(sync) => {
                            self.git_syncs.insert(id.clone(), sync);
                        }
                        RetainedObject::GitCommit(commit) => {
                            self.git_commit_records.insert(id.clone(), commit);
                        }
                        RetainedObject::GitLink(link) => {
                            self.git_link_records.insert(id.clone(), link);
                        }
                        RetainedObject::Change(change) => {
                            self.changes.insert(id.clone(), change);
                        }
                        RetainedObject::OpLogCheckpoint(checkpoint) => {
                            self.checkpoints.insert(id.clone(), checkpoint);
                        }
                    }
                }
                self.seen.insert(id, seen);
                // Every reference is pushed, so each one's expected kind is
                // compared; an object is read and expanded only once.
                stack.extend(children);
            }
        }
        Ok(Ok(()))
    }
}

fn check_seen(id: &ObjectId, expect: Expect, seen: SeenObject) -> Result<(), String> {
    if !expect.allows(seen.kind) {
        return Err(format!("object {} is not {}", id.render(), expect.name()));
    }
    if expect
        .chunk_len()
        .is_some_and(|len| seen.chunk_len != Some(len))
    {
        return Err(format!(
            "object {} does not have the chunk length its manifest entry declares",
            id.render()
        ));
    }
    Ok(())
}

fn inspect_stored_object(store: &FsStore, id: &ObjectId) -> FetchOutcome {
    let shown = id.render();
    let bytes = match store.get(id) {
        Ok(bytes) => bytes,
        Err(KernelError::NotFound(_)) => return Ok(Err(format!("missing object {shown}"))),
        Err(KernelError::Integrity(_)) => {
            return Ok(Err(format!("object {shown} doesn't hash to its ID")))
        }
        Err(KernelError::Io(e)) => {
            return Err(CliError::io(store.object_path(id), e));
        }
        Err(e) => return Err(e.into()),
    };
    let entry = match inspect_object(&bytes) {
        Ok(inspected) => extract_inspected(inspected),
        Err(DecodeError::UnknownRecord { .. }) => InspectedEntry {
            kind: None,
            chunk_len: None,
            children: Ok(Vec::new()),
            retained: None,
        },
        Err(e) => return Ok(Err(format!("object {shown} doesn't decode: {e}"))),
    };
    Ok(Ok(entry))
}

fn inspect_slice(store: &FsStore, ids: &[ObjectId], out: &mut [Option<FetchOutcome>]) {
    for (id, slot) in ids.iter().zip(out.iter_mut()) {
        *slot = Some(inspect_stored_object(store, id));
    }
}

fn fetch_and_inspect_batch(store: &FsStore, ids: &[ObjectId]) -> Vec<Option<FetchOutcome>> {
    if ids.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<Option<FetchOutcome>> = (0..ids.len()).map(|_| None).collect();
    let workers = if ids.len() < PARALLEL_OBJECT_THRESHOLD {
        1
    } else {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .min(MAX_OBJECT_VERIFY_WORKERS)
            .min(ids.len())
    };
    if workers <= 1 {
        inspect_slice(store, ids, &mut results);
        return results;
    }
    let chunk_size = ids.len().div_ceil(workers);
    std::thread::scope(|scope| {
        let mut in_chunks = ids.chunks(chunk_size);
        let mut out_chunks = results.chunks_mut(chunk_size);
        let last_in = in_chunks.next_back();
        let last_out = out_chunks.next_back();
        for (in_chunk, out_chunk) in in_chunks.zip(out_chunks) {
            scope.spawn(move || inspect_slice(store, in_chunk, out_chunk));
        }
        if let (Some(in_chunk), Some(out_chunk)) = (last_in, last_out) {
            inspect_slice(store, in_chunk, out_chunk);
        }
    });
    results
}

/// Extracts child references, chunk length, and retained bridge metadata from
/// one already-inspected object without re-decoding.
fn extract_inspected(inspected: InspectedObject) -> InspectedEntry {
    let kind = Some(inspected.kind());
    let children = match &inspected {
        InspectedObject::FileManifest(manifest) => {
            let total = manifest
                .chunks
                .iter()
                .try_fold(0u64, |sum, (_, len)| sum.checked_add(*len));
            if total != Some(manifest.total_length) {
                Err("has a manifest whose chunk lengths don't add up to its total length".into())
            } else {
                Ok(inspected
                    .child_refs()
                    .into_iter()
                    .map(|child| (child.id, Expect::from(child.expect)))
                    .collect())
            }
        }
        _ => Ok(inspected
            .child_refs()
            .into_iter()
            .map(|child| (child.id, Expect::from(child.expect)))
            .collect()),
    };
    let (chunk_len, retained) = match inspected {
        InspectedObject::Chunk { len } => (Some(len), None),
        InspectedObject::GitLink(link) => (None, Some(RetainedObject::GitLink(link))),
        InspectedObject::Change(change) => (None, Some(RetainedObject::Change(change))),
        InspectedObject::GitSync(sync) => (None, Some(RetainedObject::GitSync(sync))),
        InspectedObject::GitCommit(commit) => (None, Some(RetainedObject::GitCommit(commit))),
        InspectedObject::OpLogCheckpoint(cp) => (None, Some(RetainedObject::OpLogCheckpoint(cp))),
        InspectedObject::Blob { .. }
        | InspectedObject::AgentChangeWarrant(_)
        | InspectedObject::View(_)
        | InspectedObject::Tree(_)
        | InspectedObject::Conflict(_)
        | InspectedObject::MultiConflict(_)
        | InspectedObject::FileManifest(_) => (None, None),
    };
    InspectedEntry {
        kind,
        chunk_len,
        children,
        retained,
    }
}
