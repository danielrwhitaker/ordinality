// Feature: m3-colocated-git, Property 12: Verify catches tampered bridge records
//!
//! Property 12 (design.md, "Correctness Properties"; requirements 15.1-15.5):
//! for generated histories with imports and exports, `ord verify` passes
//! without reading `.git` — here, with `.git` removed — and fails at the
//! first Operation naming the problem for a changed byte in a
//! Git_Commit_Record body or Git_ID, a record whose Revision parents disagree
//! with its commit body, two records mapping one Git_ID to different
//! Revisions, a git export Operation whose output View differs from its input
//! View, and a removed bridge object.
//!
//! Real Git runs in the scratch work tree (`git_common` isolation, fixed
//! identity): the commit objects and the submodule tree are written into a
//! real `.git` object store, and the kernel's Git_IDs are checked against the
//! ones `git hash-object` returns. The colocated operation history itself is
//! written by hand as in `backend_verify.rs`: task 6.2's drift detection may
//! not be merged, so no drift is generated, and export Operations predate
//! task 6.4. Objects and log frames are written with plain file writes rather
//! than the durable production path; `ord verify` reads only the bytes on
//! disk, which are identical, and this keeps a hundred cases inside the time
//! budget. The expected failure positions come from this file's own
//! bookkeeping, never from `verify.rs`.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::LazyLock;

use pqvcs_cli::repo::Repo;
use pqvcs_cli::CliError;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, GitCommitRecord, GitId, GitLink, GitObjectType, GitSyncRecord, HeadState,
    ObjectFormat, Origin,
};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::{
    op_type, LocalOperationRecord, PublicKeyFile, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::FsStore;
use proptest::prelude::*;
use proptest::test_runner::{RngSeed, TestRunner};

use pqvcs_cli_test_support::fixture::{copy_dir_linking_objects, frames, verify_at, write_frames};
use pqvcs_cli_test_support::git::{git_executable, verify_git_version};
use pqvcs_cli_test_support::{checked_action as git_ok, TestDir};

const CASES: u32 = 100;
const ALG: HashAlgorithm = HashAlgorithm::Sha384;
const PROFILE: Profile = Profile::Default;
const MAIN_REF: &[u8] = b"refs/heads/main";

/// The tampering applied to the copy, one class per case.
#[derive(Debug, Clone, Copy)]
enum Tamper {
    /// One byte changed in a stored Git_Commit_Record body, Git_ID unchanged.
    BodyByte,
    /// One byte changed in a stored Git_Commit_Record Git_ID, body unchanged.
    GitIdByte,
    /// The mapped Revision's parents disagree with the commit body's parents.
    ParentMismatch,
    /// One Git_ID mapped to two different Revisions.
    DuplicateMapping,
    /// A git export Operation whose output View differs from its input View.
    ExportView,
    /// A Git_Commit_Record object removed from the object store.
    RemoveCommit,
    /// A Git_Sync_Record object removed from the object store.
    RemoveSync,
    /// A Git_Link object removed from the object store.
    RemoveGitLink,
}

#[derive(Debug, Clone)]
struct CaseInput {
    format: ObjectFormat,
    /// Commits in the history including the exported root: 2..=4.
    commits: usize,
    /// Commit 2 branches from the root instead of following commit 1.
    branch: bool,
    /// Commit 3 merges commits 1 and 2 instead of following commit 2.
    merge: bool,
    /// Where the imported commits split into two import Operations, if they do.
    split: usize,
    tamper: Tamper,
    /// Picks a commit or object among several.
    pick: usize,
    /// Picks the byte to change.
    byte: usize,
    /// Picks the bit to flip.
    bit: u8,
}

fn case_input() -> impl Strategy<Value = CaseInput> {
    (
        prop::sample::select(vec![ObjectFormat::Sha1, ObjectFormat::Sha256]),
        2usize..=4,
        any::<bool>(),
        any::<bool>(),
        any::<usize>(),
        prop::sample::select(vec![
            Tamper::BodyByte,
            Tamper::GitIdByte,
            Tamper::ParentMismatch,
            Tamper::DuplicateMapping,
            Tamper::ExportView,
            Tamper::RemoveCommit,
            Tamper::RemoveSync,
            Tamper::RemoveGitLink,
        ]),
        any::<usize>(),
        any::<usize>(),
        0u8..8,
    )
        .prop_map(
            |(format, commits, branch, merge, split, tamper, pick, byte, bit)| CaseInput {
                format,
                commits,
                branch,
                merge,
                split,
                tamper,
                pick,
                byte,
                bit,
            },
        )
}

/// Commit `i`'s parent commit indexes: a small shaped DAG, parents first.
fn parents_of(case: &CaseInput, i: usize) -> Vec<usize> {
    match i {
        0 => vec![],
        1 => vec![0],
        2 if case.branch => vec![0],
        2 => vec![1],
        3 if case.merge => vec![1, 2],
        3 => vec![2],
        _ => vec![i - 1],
    }
}

/// Isolates Git configuration for a scratch work tree rooted under `home`.
fn isolate_git_dir(command: &mut Command, home: &Path) {
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .env("GIT_AUTHOR_NAME", "Ord Test Author")
        .env("GIT_AUTHOR_EMAIL", "author@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Ord Test Committer")
        .env("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        "GIT_REPLACE_REF_BASE",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_DEFAULT_HASH",
        "GIT_DEFAULT_REF_FORMAT",
        "GIT_TEMPLATE_DIR",
        "ORD_AGENT_KEY",
        "ORD_AGENT_RUN",
        "ORD_TEST_INDEX_RETRY_MS",
    ] {
        command.env_remove(variable);
    }
}

/// Runs Git in `work` with configuration isolated under `home`.
fn git_in(home: &Path, work: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(git_executable());
    command.current_dir(work).args(args);
    isolate_git_dir(&mut command, home);
    command.output().expect("run Git in the scratch repository")
}

/// Git in `work` with `input` on standard input and configuration isolated under `home`.
fn git_stdin_in(home: &Path, work: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut command = Command::new(git_executable());
    command
        .current_dir(work)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_git_dir(&mut command, home);
    let mut child = command
        .spawn()
        .expect("spawn Git in the scratch repository");
    child.stdin.take().unwrap().write_all(input).unwrap();
    child
        .wait_with_output()
        .expect("run Git in the scratch repository")
}

/// A commit body with fixed identity and timestamps, well-formed per
/// `parse_commit_body`: tree, parents, author, committer, optional change header,
/// empty line, message.
fn commit_body(
    tree: &GitId,
    parents: &[GitId],
    change_id: Option<ChangeId>,
    message: &[u8],
) -> Vec<u8> {
    let mut body = format!("tree {}\n", hex::encode(tree.bytes())).into_bytes();
    for parent in parents {
        body.extend_from_slice(format!("parent {}\n", hex::encode(parent.bytes())).as_bytes());
    }
    body.extend_from_slice(
        b"author Ord Test Author <author@ord.invalid> 1700000000 +0000\n\
          committer Ord Test Committer <committer@ord.invalid> 1700000000 +0000\n",
    );
    if let Some(change_id) = change_id {
        body.extend_from_slice(format!("ord-change {}\n", change_id.render()).as_bytes());
    }
    body.push(b'\n');
    body.extend_from_slice(message);
    body.push(b'\n');
    body
}

/// Writes encoded object bytes into the store under `.ord` with a plain file
/// write. The bytes are exactly what the durable production path persists;
/// only the crash-durability syscalls are skipped.
fn put_object(ord_dir: &Path, encoded: &[u8]) -> ObjectId {
    let id = ObjectId::of_encoded(ALG, encoded);
    let path = FsStore::new(ord_dir, ALG).object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, encoded).unwrap();
    id
}

fn put<T: Canonical>(ord_dir: &Path, object: &T) -> ObjectId {
    put_object(ord_dir, &object.encode().unwrap())
}

/// Signs one Operation and returns its frame body and chain link.
fn sign_op(
    key: &KeyPair,
    repository: &[u8],
    operation_type: u64,
    previous: Vec<u8>,
    inputs: Vec<ObjectId>,
    outputs: Vec<ObjectId>,
    client_time: u64,
) -> (Vec<u8>, Vec<u8>) {
    let rec = LocalOperationRecord {
        operation_type,
        repository: repository.to_vec(),
        signer: key.key_id(),
        delegation: None,
        agent_run: None,
        previous,
        inputs,
        outputs,
        client_time,
    };
    let signed = SignedRecord::sign(&rec, key, PROFILE).unwrap();
    let link = ALG.digest(&signed.payload);
    let body = StoredRecord::from_signed(&signed).encode().unwrap();
    (body, link)
}

/// Accumulates signed Operation frames and the chain state while a history
/// is built. Operations get strictly increasing client times.
struct OpWriter<'a> {
    key: &'a KeyPair,
    repository: &'a [u8],
    bodies: Vec<Vec<u8>>,
    previous: Vec<u8>,
}

impl OpWriter<'_> {
    fn new<'a>(key: &'a KeyPair, repository: &'a [u8]) -> OpWriter<'a> {
        OpWriter {
            key,
            repository,
            bodies: Vec::new(),
            previous: ALG.zero(),
        }
    }

    fn position(&self) -> usize {
        self.bodies.len()
    }

    fn push(&mut self, operation_type: u64, inputs: Vec<ObjectId>, outputs: Vec<ObjectId>) {
        let time = self.bodies.len() as u64 + 1;
        let (body, link) = sign_op(
            self.key,
            self.repository,
            operation_type,
            std::mem::take(&mut self.previous),
            inputs,
            outputs,
            time,
        );
        self.previous = link;
        self.bodies.push(body);
    }
}

/// The signer chain head after the last frame in `oplog`.
fn chain_head(oplog: &Path) -> Vec<u8> {
    match frames(oplog).last() {
        Some(body) => {
            let stored = StoredRecord::decode(body).unwrap();
            ALG.digest(&stored.payload)
        }
        None => ALG.zero(),
    }
}

/// Appends one properly signed and chained Operation frame to the copied
/// repository's log.
fn append_op(
    copy_ord: &Path,
    key: &KeyPair,
    repository: &[u8],
    operation_type: u64,
    inputs: Vec<ObjectId>,
    outputs: Vec<ObjectId>,
) {
    let oplog = copy_ord.join("oplog");
    let previous = chain_head(&oplog);
    let (body, _) = sign_op(
        key,
        repository,
        operation_type,
        previous,
        inputs,
        outputs,
        1_000,
    );
    let mut all = frames(&oplog);
    all.push(body);
    write_frames(&oplog, &all);
}

/// A fresh revision in `copy_ord` with `parents` and the shared tree.
fn new_revision(copy_ord: &Path, tree: &ObjectId, parents: Vec<ObjectId>) -> ObjectId {
    put(
        copy_ord,
        &Change {
            id: ChangeId::random().unwrap(),
            parents,
            predecessors: vec![],
            tree: tree.clone(),
            description: b"tampered import".to_vec(),
            time: 99,
        },
    )
}

/// Stores `record` and a sync record around it in `copy_ord`, then appends
/// the git import Operation. Returns nothing; the position is the caller's.
fn import_records(
    copy_ord: &Path,
    key: &KeyPair,
    repository: &[u8],
    format: ObjectFormat,
    view: &ObjectId,
    record: GitCommitRecord,
    revision: ObjectId,
) {
    let record_id = put(copy_ord, &record);
    let sync = GitSyncRecord::new(
        format,
        HeadState::Attached(MAIN_REF.to_vec()),
        vec![],
        vec![record_id],
        vec![revision],
    )
    .unwrap();
    let sync_id = put(copy_ord, &sync);
    append_op(
        copy_ord,
        key,
        repository,
        op_type::GIT_IMPORT,
        vec![view.clone()],
        vec![view.clone(), sync_id],
    );
}

/// What a built case needs for tampering and for independent positions.
struct Built {
    dir: TestDir,
    root: PathBuf,
    tree_id: GitId,
    tree_object: ObjectId,
    git_ids: Vec<GitId>,
    bodies: Vec<Vec<u8>>,
    /// The initial revision, then one per non-root commit, in commit order.
    revisions: Vec<ObjectId>,
    /// Operation position and Object_ID of each Git_Commit_Record.
    commit_objects: Vec<(usize, ObjectId)>,
    /// Operation position and Object_ID of each Git_Sync_Record.
    sync_objects: Vec<(usize, ObjectId)>,
    gitlink_object: ObjectId,
    view: ObjectId,
    ops: usize,
}

impl Built {
    fn ord_dir(&self) -> PathBuf {
        self.root.join(".ord")
    }
}

/// Builds a valid history: init, one export of the root commit, and one or
/// two imports of the remaining commits, with a submodule Git_Link reachable
/// from every Tree. `.git` is a real Git repository holding every object.
fn build(case: &CaseInput, key: &KeyPair, template: &Path, repository: &[u8]) -> Built {
    let dir = TestDir::new("prop-git-verify");
    let root = dir.path().join("work");
    fs::create_dir_all(&root).unwrap();

    // Real Git in the scratch work tree, instantiated from the per-format
    // cached template holding the constant `0x5a` submodule tree.
    let git_template = shared_git_template(case.format);
    copy_dir_linking_objects(&git_template.git_dir, &root.join(".git"));
    let submodule = git_template.submodule.clone();
    let tree_id = git_template.tree_id.clone();

    // Commit bodies and Git_IDs, computed in dependency order and then
    // written into the real object store in one `git hash-object` run; the
    // kernel's ids must match real Git's exactly.
    let initial_change_id = ChangeId::random().unwrap();
    let mut git_ids: Vec<GitId> = Vec::new();
    let mut bodies = Vec::new();
    for i in 0..case.commits {
        let parents: Vec<GitId> = parents_of(case, i)
            .iter()
            .map(|&p| git_ids[p].clone())
            .collect();
        let message = format!("case {:x} commit {i}\n", case.pick);
        let change_header = (i == 0).then_some(initial_change_id);
        let body = commit_body(&tree_id, &parents, change_header, message.as_bytes());
        git_ids.push(git_object_id(case.format, GitObjectType::Commit, &body));
        bodies.push(body);
    }
    let body_dir = root.join("bodies");
    fs::create_dir_all(&body_dir).unwrap();
    let mut args = vec!["hash-object", "-w", "-t", "commit"];
    let mut paths = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        let path = body_dir.join(format!("c{i}"));
        fs::write(&path, body).unwrap();
        paths.push(
            path.strip_prefix(&root)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/"),
        );
    }
    for path in &paths {
        args.push(path);
    }
    let out = git_ok(git_in(dir.path(), &root, &args), "git hash-object");
    let real_ids: Vec<GitId> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|line| GitId::new(case.format, &hex::decode(line).unwrap()).unwrap())
        .collect();
    assert_eq!(
        real_ids.len(),
        git_ids.len(),
        "real Git object count differs"
    );
    for (real, kernel) in real_ids.iter().zip(&git_ids) {
        assert_eq!(
            real.bytes(),
            kernel.bytes(),
            "real Git and kernel Git_IDs differ"
        );
    }

    // The repository skeleton, instantiated from the template made once per run.
    copy_dir_linking_objects(template, &root.join(".ord"));
    let ord_dir = root.join(".ord");

    // Objects: the Git_Link, the shared submodule Tree, the revisions, the
    // view and the bridge records.
    let gitlink_object = put(&ord_dir, &GitLink { id: submodule });
    let tree_object = put(
        &ord_dir,
        &Tree::new(vec![TreeEntry {
            name: b"sub".to_vec(),
            kind: EntryKind::Submodule,
            target: gitlink_object.clone(),
        }])
        .unwrap(),
    );
    let mut revisions = Vec::new();
    let initial = put(
        &ord_dir,
        &Change {
            id: initial_change_id,
            parents: vec![],
            predecessors: vec![],
            tree: tree_object.clone(),
            description: b"init".to_vec(),
            time: 0,
        },
    );
    revisions.push(initial.clone());
    for i in 1..case.commits {
        let parents: Vec<ObjectId> = parents_of(case, i)
            .iter()
            .map(|&p| revisions[p].clone())
            .collect();
        revisions.push(put(
            &ord_dir,
            &Change {
                id: ChangeId::random().unwrap(),
                parents,
                predecessors: vec![],
                tree: tree_object.clone(),
                description: format!("commit {i}").into_bytes(),
                time: i as u64,
            },
        ));
    }
    let view = put(&ord_dir, &View::new(initial.clone(), vec![]).unwrap());

    // Operations: init, export of the root commit, then the imports. Views
    // never change, which both git operation shapes allow.
    let mut writer = OpWriter::new(key, repository);
    writer.push(op_type::INIT, vec![], vec![view.clone(), initial.clone()]);

    let root_record = put(
        &ord_dir,
        &GitCommitRecord::new(
            git_ids[0].clone(),
            bodies[0].clone(),
            revisions[0].clone(),
            Origin::Exported,
            vec![],
        )
        .unwrap(),
    );
    let export_sync = put(
        &ord_dir,
        &GitSyncRecord::new(
            case.format,
            HeadState::Attached(MAIN_REF.to_vec()),
            vec![(MAIN_REF.to_vec(), git_ids[0].clone())],
            vec![root_record.clone()],
            vec![],
        )
        .unwrap(),
    );
    writer.push(
        op_type::GIT_EXPORT,
        vec![view.clone()],
        vec![view.clone(), export_sync.clone()],
    );
    let mut commit_objects = vec![(1, root_record)];
    let mut sync_objects = vec![(1, export_sync)];

    // The imports: commit records and revisions parents-first, split into one
    // or two Operations.
    let imported = case.commits - 1;
    let first_len = if case.split % 2 == 1 && imported > 1 {
        1 + case.split % (imported - 1)
    } else {
        imported
    };
    let mut groups: Vec<Vec<usize>> = vec![(1..=first_len).collect()];
    if first_len < imported {
        groups.push((first_len + 1..=imported).collect());
    }
    for group in groups {
        let mut commit_ids = Vec::new();
        let mut revision_ids = Vec::new();
        for &i in &group {
            let record = put(
                &ord_dir,
                &GitCommitRecord::new(
                    git_ids[i].clone(),
                    bodies[i].clone(),
                    revisions[i].clone(),
                    Origin::Observed,
                    vec![],
                )
                .unwrap(),
            );
            commit_ids.push(record);
            revision_ids.push(revisions[i].clone());
        }
        let position = writer.position();
        for record in &commit_ids {
            commit_objects.push((position, record.clone()));
        }
        let sync = put(
            &ord_dir,
            &GitSyncRecord::new(
                case.format,
                HeadState::Attached(MAIN_REF.to_vec()),
                vec![(MAIN_REF.to_vec(), git_ids[*group.last().unwrap()].clone())],
                commit_ids,
                revision_ids,
            )
            .unwrap(),
        );
        sync_objects.push((position, sync.clone()));
        writer.push(
            op_type::GIT_IMPORT,
            vec![view.clone()],
            vec![view.clone(), sync],
        );
    }
    let ops = writer.position();
    write_frames(&ord_dir.join("oplog"), &writer.bodies);

    Built {
        dir,
        root,
        tree_id,
        tree_object,
        git_ids,
        bodies,
        revisions,
        commit_objects,
        sync_objects,
        gitlink_object,
        view,
        ops,
    }
}

/// Applies the case's tampering to a copy of the repository and returns the
/// independently computed failure position and, for the semantic classes, the
/// wording verify must use.
fn tamper(
    case: &CaseInput,
    built: &Built,
    copy_ord: &Path,
    key: &KeyPair,
    repository: &[u8],
) -> (usize, Option<&'static str>) {
    match case.tamper {
        Tamper::BodyByte | Tamper::GitIdByte => {
            let i = case.pick % built.git_ids.len();
            let mut body = built.bodies[i].clone();
            let mut id_bytes = built.git_ids[i].bytes().to_vec();
            if matches!(case.tamper, Tamper::BodyByte) {
                let at = case.byte % body.len();
                body[at] ^= 1 << case.bit;
            } else {
                let at = case.byte % id_bytes.len();
                id_bytes[at] ^= 1 << case.bit;
            }
            let id = GitId::new(case.format, &id_bytes).unwrap();
            let parents: Vec<ObjectId> = parents_of(case, i)
                .iter()
                .map(|&p| built.revisions[p].clone())
                .collect();
            let revision = new_revision(copy_ord, &built.tree_object, parents);
            let record =
                GitCommitRecord::new(id, body, revision.clone(), Origin::Observed, vec![]).unwrap();
            import_records(
                copy_ord,
                key,
                repository,
                case.format,
                &built.view,
                record,
                revision,
            );
            (built.ops, Some("Git_ID that doesn't match its body"))
        }
        Tamper::ParentMismatch => {
            // The body names the root commit as its only parent, but the
            // revision has no parents at all.
            let body = commit_body(
                &built.tree_id,
                std::slice::from_ref(&built.git_ids[0]),
                None,
                b"parent mismatch\n",
            );
            let id = git_object_id(case.format, GitObjectType::Commit, &body);
            let revision = new_revision(copy_ord, &built.tree_object, vec![]);
            let record =
                GitCommitRecord::new(id, body, revision.clone(), Origin::Observed, vec![]).unwrap();
            import_records(
                copy_ord,
                key,
                repository,
                case.format,
                &built.view,
                record,
                revision,
            );
            (built.ops, Some("aren't the revision's parents in order"))
        }
        Tamper::DuplicateMapping => {
            let i = case.pick % built.git_ids.len();
            let parents: Vec<ObjectId> = parents_of(case, i)
                .iter()
                .map(|&p| built.revisions[p].clone())
                .collect();
            let revision = new_revision(copy_ord, &built.tree_object, parents);
            let record = GitCommitRecord::new(
                built.git_ids[i].clone(),
                built.bodies[i].clone(),
                revision.clone(),
                Origin::Observed,
                vec![],
            )
            .unwrap();
            import_records(
                copy_ord,
                key,
                repository,
                case.format,
                &built.view,
                record,
                revision,
            );
            (built.ops, Some("maps its Git_ID to two revisions"))
        }
        Tamper::ExportView => {
            let wc = new_revision(copy_ord, &built.tree_object, vec![]);
            let new_view = put(copy_ord, &View::new(wc, vec![]).unwrap());
            let sync = GitSyncRecord::new(
                case.format,
                HeadState::Attached(MAIN_REF.to_vec()),
                vec![],
                vec![],
                vec![],
            )
            .unwrap();
            let sync_id = put(copy_ord, &sync);
            append_op(
                copy_ord,
                key,
                repository,
                op_type::GIT_EXPORT,
                vec![built.view.clone()],
                vec![new_view, sync_id],
            );
            (built.ops, Some("must keep the view unchanged"))
        }
        Tamper::RemoveCommit => {
            let (position, id) = &built.commit_objects[case.pick % built.commit_objects.len()];
            let path = FsStore::new(copy_ord, ALG).object_path(id);
            fs::remove_file(path).unwrap();
            (*position, None)
        }
        Tamper::RemoveSync => {
            let (position, id) = &built.sync_objects[case.pick % built.sync_objects.len()];
            let path = FsStore::new(copy_ord, ALG).object_path(id);
            fs::remove_file(path).unwrap();
            (*position, None)
        }
        Tamper::RemoveGitLink => {
            let path = FsStore::new(copy_ord, ALG).object_path(&built.gitlink_object);
            fs::remove_file(path).unwrap();
            (0, None)
        }
    }
}

fn run_case(
    case: &CaseInput,
    key: &KeyPair,
    template: &Path,
    repository: &[u8],
) -> Result<(), TestCaseError> {
    let built = build(case, key, template, repository);

    // Positive: verifies with the real `.git` present, and again with it
    // removed — verify never reads it.
    verify_at(&built.root).unwrap();
    fs::remove_dir_all(built.root.join(".git")).unwrap();
    verify_at(&built.root).unwrap();

    // Tamper a copy without touching the original.
    let copy_root = built.dir.path().join("copy");
    let copy_ord = copy_root.join(".ord");
    copy_dir_linking_objects(&built.ord_dir(), &copy_ord);
    let (expected, needle) = tamper(case, &built, &copy_ord, key, repository);

    match verify_at(&copy_root) {
        Err(CliError::Verify { position, reason }) => {
            prop_assert_eq!(
                position,
                expected as u64,
                "wrong failure position for {:?}: {}",
                case.tamper,
                reason
            );
            if let Some(needle) = needle {
                prop_assert!(
                    reason.contains(needle),
                    "reason for {:?} must contain {needle:?}: {reason}",
                    case.tamper
                );
            }
        }
        other => {
            return Err(TestCaseError::fail(format!(
                "expected a verify failure for {:?}, got {other:?}",
                case.tamper
            )));
        }
    }

    Ok(())
}

/// A pre-initialized `.git` directory and constant `0x5a` submodule tree
/// cached once per object format per test binary.
struct GitTemplate {
    _dir: TestDir,
    git_dir: PathBuf,
    submodule: GitId,
    tree_id: GitId,
}

impl GitTemplate {
    fn new(format: ObjectFormat) -> Self {
        verify_git_version();
        let name = match format {
            ObjectFormat::Sha1 => "prop-git-verify-git-sha1",
            ObjectFormat::Sha256 => "prop-git-verify-git-sha256",
        };
        let dir = TestDir::new(name);
        let work = dir.path().join("work");
        fs::create_dir_all(&work).unwrap();

        let mut init = vec!["init", "--quiet", "--template="];
        if format == ObjectFormat::Sha256 {
            init.push("--object-format=sha256");
        }
        git_ok(git_in(dir.path(), &work, &init), "git init");
        fs::OpenOptions::new()
            .append(true)
            .open(work.join(".git/config"))
            .expect("open template .git/config")
            .write_all(b"\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n")
            .expect("append template .git/config");

        let submodule = GitId::new(format, &vec![0x5a; format.digest_len()]).unwrap();
        let spec = format!("160000 commit {}\tsub\n", hex::encode(submodule.bytes()));
        let out = git_ok(
            git_stdin_in(dir.path(), &work, &["mktree"], spec.as_bytes()),
            "git mktree",
        );
        let tree_hex = String::from_utf8(out).unwrap().trim().to_owned();
        let tree_id = GitId::new(format, &hex::decode(&tree_hex).unwrap()).unwrap();

        Self {
            _dir: dir,
            git_dir: work.join(".git"),
            submodule,
            tree_id,
        }
    }
}

fn shared_git_template(format: ObjectFormat) -> &'static GitTemplate {
    static SHA1: LazyLock<GitTemplate> = LazyLock::new(|| GitTemplate::new(ObjectFormat::Sha1));
    static SHA256: LazyLock<GitTemplate> = LazyLock::new(|| GitTemplate::new(ObjectFormat::Sha256));
    match format {
        ObjectFormat::Sha1 => &SHA1,
        ObjectFormat::Sha256 => &SHA256,
    }
}

/// A keypair and `.ord` skeleton made once per test binary: copies of it are
/// byte-identical to what `Repo::init` and the first recorded Operation would
/// persist, without repeating key generation or durable-write cost per shard.
fn shared_fixture() -> &'static (KeyPair, TestDir, PathBuf, Vec<u8>) {
    static FIXTURE: LazyLock<(KeyPair, TestDir, PathBuf, Vec<u8>)> = LazyLock::new(|| {
        let key = KeyPair::generate(PROFILE).unwrap();
        let dir = TestDir::new("prop-git-verify-template");
        let ord_dir = dir.path().join(".ord");
        let repository = {
            let repo = Repo::init(dir.path(), ALG, PROFILE).unwrap();
            repo.config().repository.to_vec()
        };
        let signers = ord_dir.join("signers");
        fs::create_dir_all(&signers).unwrap();
        let encoded = PublicKeyFile {
            key: key.public().clone(),
        }
        .encode()
        .unwrap();
        fs::write(signers.join(hex::encode(key.key_id().as_bytes())), encoded).unwrap();
        (key, dir, ord_dir, repository)
    });
    &FIXTURE
}

const VERIFY_SHARD_SEEDS: [u64; 8] = [
    0x0b45_91ac_27de_3681,
    0x8c32_5fe0_a714_bd96,
    0x51d9_c2b8_04ea_673f,
    0xee70_1396_5acb_824d,
    0x3a64_8d1f_b902_75ce,
    0xc518_e74a_32f6_90b3,
    0x74ab_09c5_d831_e62a,
    0x9f2e_6381_4c7d_0a59,
];

fn verify_config(shard: usize, cases: u32) -> ProptestConfig {
    let mut config = ProptestConfig::with_cases(cases);
    config.rng_seed = RngSeed::Fixed(VERIFY_SHARD_SEEDS[shard]);
    config
}

fn verify_catches_tampered_bridge_records_shard(shard: usize) {
    let cases = u32::try_from(
        pqvcs_cli_test_support::shard_indices_with_offset(
            pqvcs_cli_test_support::cases(CASES),
            shard,
            VERIFY_SHARD_SEEDS.len(),
            pqvcs_cli_test_support::shard_offset("prop_git_verify"),
        )
        .len(),
    )
    .expect("shard case count fits in u32");
    if cases == 0 {
        return;
    }
    let (key, _template_dir, template_ord, repository) = shared_fixture();
    let mut runner = TestRunner::new(verify_config(shard, cases));
    runner
        .run(&case_input(), |case| {
            run_case(&case, key, template_ord, repository)
        })
        .unwrap();
}

#[test]
fn verify_catches_tampered_bridge_records_shard_0() {
    verify_catches_tampered_bridge_records_shard(0);
}

#[test]
fn verify_catches_tampered_bridge_records_shard_1() {
    verify_catches_tampered_bridge_records_shard(1);
}

#[test]
fn verify_catches_tampered_bridge_records_shard_2() {
    verify_catches_tampered_bridge_records_shard(2);
}

#[test]
fn verify_catches_tampered_bridge_records_shard_3() {
    verify_catches_tampered_bridge_records_shard(3);
}

#[test]
fn verify_catches_tampered_bridge_records_shard_4() {
    verify_catches_tampered_bridge_records_shard(4);
}

#[test]
fn verify_catches_tampered_bridge_records_shard_5() {
    verify_catches_tampered_bridge_records_shard(5);
}

#[test]
fn verify_catches_tampered_bridge_records_shard_6() {
    verify_catches_tampered_bridge_records_shard(6);
}

#[test]
fn verify_catches_tampered_bridge_records_shard_7() {
    verify_catches_tampered_bridge_records_shard(7);
}
