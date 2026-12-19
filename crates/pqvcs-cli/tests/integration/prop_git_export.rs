// Feature: m3-colocated-git, Property 7: Exported history is what Git expects
//!
//! Checks small signed histories against the real Git object store, refs and
//! porcelain, using the signed View, immutable Trees and working bytes as inputs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use pqvcs_cli::git::objects::{tree_body, GitTreeEntry, LooseWriter};
use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::conflict;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams, CHUNK_THRESHOLD};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType, GitSyncRecord,
    HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry, View,
};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;
use proptest::prelude::*;

use crate::common::{self, checked_args, Sor};
use crate::git_common::{git, isolate_git};

const FORMAT: ObjectFormat = ObjectFormat::Sha1;
const MAIN: &str = "refs/heads/main";
const TOPIC: &str = "refs/heads/topic";
const IDENTITY: &str = "Export Test <export@ord.invalid>";
const STORY: &str = "story.txt";
const ATTRIBUTES: &[u8] = b"/story.txt text eol=lf\n";
const FOREIGN_PATH: &str = "SOR~17";

type Refs = BTreeMap<String, GitId>;
type GitEntries = BTreeMap<String, (u32, GitId)>;

fn git_ok(sor: &Sor, args: &[&str]) -> Vec<u8> {
    checked_args(git(sor, args), args)
}

fn sor_ok(sor: &Sor, args: &[&str]) {
    let mut command = sor.command(args);
    isolate_git(&mut command, sor);
    command.env_remove("ORD_GIT");
    checked_args(command.output().unwrap(), args);
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn put(repo: &Repo, object: &impl Canonical) -> ObjectId {
    repo.store().put(&object.encode().unwrap()).unwrap()
}

fn file(repo: &Repo, bytes: &[u8]) -> ObjectId {
    store_file(
        repo.store(),
        repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn oid(text: &str) -> GitId {
    GitId::new(FORMAT, &hex::decode(text).unwrap()).unwrap()
}

fn git_hex(id: &GitId) -> String {
    hex::encode(id.bytes())
}

fn fixture_ref(sor: &Sor, name: &str, id: &GitId) {
    let path = sor.work().join(".git").join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("{}\n", git_hex(id))).unwrap();
}

fn fixture_revision(tag: u8, tree: ObjectId) -> Change {
    Change {
        id: ChangeId([tag; 16]),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: format!("fixture revision {tag}\n").into_bytes(),
        time: 1_700_000_000_123,
    }
}

fn mode_fixture(repo: &Repo) -> ObjectId {
    let conflict = put(
        repo,
        &Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::entry(EntryKind::File, file(repo, b"mine\n")),
            base: ConflictSide::entry(EntryKind::File, file(repo, b"base\n")),
            other: ConflictSide::absent(),
        },
    );
    let module = put(
        repo,
        &GitLink {
            id: GitId::new(FORMAT, &[7; 20]).unwrap(),
        },
    );
    let manifest = file(
        repo,
        &vec![b'x'; usize::try_from(CHUNK_THRESHOLD).unwrap() + 17],
    );
    let entries = [
        ("script", EntryKind::Executable, file(repo, b"echo hi\n")),
        ("link", EntryKind::Symlink, file(repo, b"script")),
        ("conflict", EntryKind::Conflict, conflict),
        ("submodule", EntryKind::Submodule, module),
        ("chunked", EntryKind::File, manifest),
    ]
    .into_iter()
    .map(|(name, kind, target)| TreeEntry {
        name: name.as_bytes().to_vec(),
        kind,
        target,
    })
    .collect();
    let tree = put(repo, &Tree::new(entries).unwrap());
    put(repo, &fixture_revision(3, tree))
}

struct Observed {
    revision: ObjectId,
    foreign: ForeignEntry,
}

/// Installs a matching Git state and import record before activating the bridge.
/// The alternate parent tests parent order. The branch-only revision tests
/// non-file modes without requiring native symlinks or chmod on Windows.
fn seed_history(sor: &Sor, writer: &LooseWriter) -> Observed {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (mut index, _) = OpIndex::open(&repo).unwrap();
    let view: View = load(&repo, index.current_view().unwrap());
    let initial: Change = load(&repo, &view.working_copy);
    let first = fixture_revision(1, initial.tree.clone());
    let revision = put(&repo, &first);
    let second = put(&repo, &fixture_revision(2, initial.tree.clone()));
    let branch_only = mode_fixture(&repo);

    let bytes = b"foreign bytes not representable in a ord Tree\n";
    fs::write(sor.work().join(FOREIGN_PATH), bytes).unwrap();
    let foreign = ForeignEntry {
        path: FOREIGN_PATH.as_bytes().to_vec(),
        mode: 0o100644,
        id: writer.write(GitObjectType::Blob, bytes).unwrap(),
    };
    let tree = tree_body(&[GitTreeEntry {
        mode: u64::from(foreign.mode),
        name: foreign.path.clone(),
        id: foreign.id.clone(),
    }])
    .unwrap();
    let tree_id = writer.write(GitObjectType::Tree, &tree).unwrap();
    let body = format!(
        "tree {}\nauthor {IDENTITY} 1700000000 +0000\ncommitter {IDENTITY} 1700000000 +0000\n\
         sor-change {}\n\n{}",
        git_hex(&tree_id),
        first.id.render(),
        std::str::from_utf8(&first.description).unwrap(),
    )
    .into_bytes();
    let commit = writer.write(GitObjectType::Commit, &body).unwrap();
    for name in [MAIN, TOPIC] {
        fixture_ref(sor, name, &commit);
    }
    git_ok(sor, &["read-tree", &git_hex(&commit)]);

    let observed = GitCommitRecord::new(
        commit.clone(),
        body,
        revision.clone(),
        Origin::Observed,
        vec![foreign.clone()],
    )
    .unwrap();
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(TOPIC.as_bytes().to_vec()),
        vec![
            (MAIN.as_bytes().to_vec(), commit.clone()),
            (TOPIC.as_bytes().to_vec(), commit),
        ],
        vec![put(&repo, &observed)],
        vec![revision.clone()],
    )
    .unwrap();
    let working = put(
        &repo,
        &Change {
            parents: vec![revision.clone(), second],
            ..initial
        },
    );
    let next = View::new(
        working,
        vec![
            (b"main".to_vec(), revision.clone()),
            (b"topic".to_vec(), revision.clone()),
            (b"parked:topic:1".to_vec(), branch_only),
        ],
    )
    .unwrap();
    let signer = device_signer(&repo, &KeyStore::file(sor.key_dir()), &mut Vec::new()).unwrap();
    record(
        &repo,
        &mut index,
        &signer,
        op_type::GIT_IMPORT,
        &next,
        &[put(&repo, &sync)],
        None,
    )
    .unwrap();
    Observed { revision, foreign }
}

fn setup(sor: &Sor, seeded: bool) -> (Refs, Option<Observed>) {
    let initial_branch = if seeded { "topic" } else { "main" };
    git_ok(
        sor,
        &[
            "init",
            "--quiet",
            "--template=",
            "--object-format=sha1",
            "-b",
            initial_branch,
        ],
    );
    let dot_git = sor.work().join(".git");
    OpenOptions::new()
        .append(true)
        .open(dot_git.join("config"))
        .unwrap()
        .write_all(
            b"\n[core]\n\tautocrlf = false\n\teol = lf\n\tfilemode = false\n\n\
              [user]\n\tname = Export Test\n\temail = export@ord.invalid\n",
        )
        .unwrap();
    sor_ok(sor, &["init", "--no-git"]);

    let writer = LooseWriter::new(dot_git.join("objects"), FORMAT);
    let sentinel = writer
        .write(GitObjectType::Blob, b"keep this ref\n")
        .unwrap();
    let protected: Refs = ["refs/tags/fixture", "refs/sor/parked/topic/not-a-number"]
        .into_iter()
        .map(|name| {
            fixture_ref(sor, name, &sentinel);
            (name.to_owned(), sentinel.clone())
        })
        .collect();
    let observed = seeded.then(|| seed_history(sor, &writer));

    git_ok(sor, &["init", "--bare", "-q", "--template=", ".sor/.git"]);
    fs::create_dir_all(dot_git.join("info")).unwrap();
    fs::write(dot_git.join("info/exclude"), b"/.sor/\n*.local\n").unwrap();
    let bridge = sor.work().join(".sor/git");
    fs::create_dir_all(bridge.join("no-hooks")).unwrap();
    fs::write(bridge.join("config"), b"format = 1\nobject_format = sha1\n").unwrap();
    (protected, observed)
}

/// Models the fixture's `core.autocrlf=false`, `core.eol=lf` and
/// `/story.txt text eol=lf`: only `story.txt` is normalized on clean.
fn clean(path: &str, bytes: &[u8]) -> GitId {
    let mut normalized = Vec::new();
    let bytes = if path == STORY {
        let mut rest = bytes;
        while let Some((&byte, tail)) = rest.split_first() {
            if byte != b'\r' || !tail.starts_with(b"\n") {
                normalized.push(byte);
            }
            rest = tail;
        }
        normalized.as_slice()
    } else {
        bytes
    };
    git_object_id(FORMAT, GitObjectType::Blob, bytes)
}

#[derive(Default)]
struct SorTree {
    leaves: GitEntries,
    dirs: BTreeMap<String, ObjectId>,
}

fn sor_tree(repo: &Repo, tree_id: &ObjectId, prefix: &str, result: &mut SorTree) {
    let tree: Tree = load(repo, tree_id);
    for entry in tree.entries() {
        let name = std::str::from_utf8(&entry.name).unwrap();
        let path = format!("{prefix}{name}");
        let leaf = match entry.kind {
            EntryKind::Directory => {
                sor_tree(repo, &entry.target, &format!("{path}/"), result);
                result.dirs.insert(path, entry.target.clone());
                continue;
            }
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(repo.store(), &entry.target).unwrap();
                let mode = if entry.kind == EntryKind::File {
                    0o100644
                } else {
                    0o100755
                };
                (mode, clean(&path, &bytes))
            }
            EntryKind::Symlink => {
                let bytes = read_file(repo.store(), &entry.target).unwrap();
                (0o120000, git_object_id(FORMAT, GitObjectType::Blob, &bytes))
            }
            EntryKind::Conflict => {
                let conflict = load(repo, &entry.target);
                let Some(bytes) = conflict::render(repo.store(), &conflict).unwrap() else {
                    continue;
                };
                (0o100644, git_object_id(FORMAT, GitObjectType::Blob, &bytes))
            }
            EntryKind::Submodule => {
                let link: GitLink = load(repo, &entry.target);
                (0o160000, link.id)
            }
        };
        result.leaves.insert(path, leaf);
    }
}

fn git_tree(sor: &Sor, id: &GitId) -> GitEntries {
    let listing = git_ok(sor, &["ls-tree", "-r", "-t", "-z", &git_hex(id)]);
    std::str::from_utf8(&listing)
        .unwrap()
        .split_terminator('\0')
        .map(|row| {
            let (meta, path) = row.split_once('\t').unwrap();
            let mut fields = meta.split(' ');
            let mode = u32::from_str_radix(fields.next().unwrap(), 8).unwrap();
            let target = oid(fields.nth(1).unwrap());
            (path.to_owned(), (mode, target))
        })
        .collect()
}

struct Verified {
    id: GitId,
    root: (ObjectId, GitId),
    dirs: BTreeMap<String, (ObjectId, GitId)>,
    leaves: GitEntries,
    foreign: Vec<ForeignEntry>,
}

fn verify_commit(
    sor: &Sor,
    repo: &Repo,
    commits: &HashMap<ObjectId, Verified>,
    observed: Option<&Observed>,
    record: &GitCommitRecord,
) -> Verified {
    let revision: Change = load(repo, &record.revision);
    let parents: Vec<_> = revision.parents.iter().map(|id| &commits[id]).collect();
    let parent = parents.first().copied();
    let (origin, foreign) = observed
        .filter(|fixture| fixture.revision == record.revision)
        .map_or_else(
            || {
                (
                    Origin::Exported,
                    parent.map_or(&[][..], |commit| commit.foreign.as_slice()),
                )
            },
            |fixture| (Origin::Observed, std::slice::from_ref(&fixture.foreign)),
        );
    assert_eq!(record.origin, origin);
    assert_eq!(record.foreign_entries(), foreign);

    let body = std::str::from_utf8(&record.body).unwrap();
    let (headers, message) = body.split_once("\n\n").unwrap();
    let mut lines = headers.lines();
    let root = oid(lines.next().unwrap().strip_prefix("tree ").unwrap());
    for parent in parents {
        let expected = format!("parent {}", git_hex(&parent.id));
        assert_eq!(lines.next(), Some(expected.as_str()));
    }
    let seconds = revision.time / 1000;
    for role in ["author", "committer"] {
        let expected = format!("{role} {IDENTITY} {seconds} +0000");
        assert_eq!(lines.next(), Some(expected.as_str()));
    }
    let header = format!("sor-change {}", revision.id.render());
    assert_eq!(lines.next(), Some(header.as_str()));
    assert_eq!(lines.next(), None);
    assert_eq!(message.as_bytes(), revision.description.as_slice());
    assert_eq!(
        git_object_id(FORMAT, GitObjectType::Commit, &record.body),
        record.id,
    );

    let mut expected = SorTree::default();
    sor_tree(repo, &revision.tree, "", &mut expected);
    for entry in foreign {
        let path = std::str::from_utf8(&entry.path).unwrap().to_owned();
        assert!(expected
            .leaves
            .insert(path, (entry.mode, entry.id.clone()))
            .is_none());
    }
    let mut actual = git_tree(sor, &record.id);
    let dirs = expected
        .dirs
        .into_iter()
        .map(|(path, tree)| {
            let (mode, git) = actual.remove(&path).unwrap();
            assert_eq!(mode, 0o040000, "directory {path}");
            if let Some((_, old_git)) = parent
                .and_then(|commit| commit.dirs.get(&path))
                .filter(|(old_tree, _)| *old_tree == tree)
            {
                assert_eq!(*old_git, git, "unchanged directory {path}");
            }
            (path, (tree, git))
        })
        .collect();
    assert_eq!(actual, expected.leaves, "Git leaves for {:?}", revision.id);
    if let Some(parent) = parent.filter(|parent| parent.root.0 == revision.tree) {
        assert_eq!(parent.root.1, root, "unchanged root tree");
    }
    Verified {
        id: record.id.clone(),
        root: (revision.tree, root),
        dirs,
        leaves: actual,
        foreign: foreign.to_vec(),
    }
}

fn exportable(repo: &Repo, view: &View, working: &Change) -> HashSet<ObjectId> {
    let mut pending = working.parents.clone();
    pending.extend(view.branches().iter().map(|(_, id)| id.clone()));
    let mut revisions = HashSet::new();
    while let Some(id) = pending.pop() {
        if revisions.insert(id.clone()) {
            pending.extend(load::<Change>(repo, &id).parents);
        }
    }
    revisions
}

fn sync_records<'a>(
    repo: &'a Repo,
    index: &'a OpIndex,
) -> impl Iterator<Item = GitSyncRecord> + 'a {
    index
        .ops()
        .iter()
        .zip(index.records())
        .filter(|(op, _)| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .map(move |(_, stored)| {
            let op = stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            load(repo, &op.outputs[1])
        })
}

fn ref_name(name: &[u8]) -> String {
    let name = std::str::from_utf8(name).unwrap();
    if let Some(parked) = name.strip_prefix("parked:") {
        let (branch, number) = parked.rsplit_once(':').unwrap();
        format!("refs/sor/parked/{branch}/{number}")
    } else {
        format!("refs/heads/{name}")
    }
}

fn actual_refs(sor: &Sor) -> Refs {
    let lines = git_ok(sor, &["for-each-ref", "--format=%(refname) %(objectname)"]);
    std::str::from_utf8(&lines)
        .unwrap()
        .lines()
        .map(|line| {
            let (name, id) = line.split_once(' ').unwrap();
            (name.to_owned(), oid(id))
        })
        .collect()
}

fn check_head(
    sor: &Sor,
    previous: &HeadState,
    parent: Option<&Verified>,
    refs: &Refs,
) -> HeadState {
    let head = if let Some(parent) = parent {
        let previously_attached = match previous {
            HeadState::Attached(name) => Some(std::str::from_utf8(name).unwrap()),
            _ => None,
        };
        let branch = previously_attached
            .into_iter()
            .chain([MAIN])
            .find(|name| refs.get(*name) == Some(&parent.id));
        branch.map_or_else(
            || HeadState::Detached(parent.id.clone()),
            |name| HeadState::Attached(name.as_bytes().to_vec()),
        )
    } else {
        assert!(!refs.contains_key(MAIN), "main is not unborn");
        HeadState::Unborn(MAIN.as_bytes().to_vec())
    };
    let raw = match &head {
        HeadState::Attached(name) | HeadState::Unborn(name) => {
            format!("ref: {}", std::str::from_utf8(name).unwrap())
        }
        HeadState::Detached(id) => git_hex(id),
    };
    let actual = fs::read_to_string(sor.work().join(".git/HEAD")).unwrap();
    assert_eq!(
        actual.trim_end(),
        raw,
        "HEAD does not follow the attach rule"
    );
    head
}

fn working_files(root: &Path, prefix: &str, files: &mut BTreeMap<String, GitId>) {
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = name.to_str().unwrap();
        if prefix.is_empty() && matches!(name, ".git" | ".sor") {
            continue;
        }
        let path = format!("{prefix}{name}");
        if entry.file_type().unwrap().is_dir() {
            working_files(&entry.path(), &format!("{path}/"), files);
        } else {
            let id = clean(&path, &fs::read(entry.path()).unwrap());
            files.insert(path, id);
        }
    }
}

fn status_porcelain(sor: &Sor) -> Vec<u8> {
    git_ok(
        sor,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--no-renames",
        ],
    )
}

/// Git can report a changed raw size without rehashing, even on `--refresh`.
/// Invalidate just the stat data of the verified, ordinary stage-zero entry.
fn refresh_story_stat(sor: &Sor, mode: u32, blob: &GitId) {
    let id = git_hex(blob);
    let entry = git_ok(sor, &["ls-files", "-v", "--stage", "--", STORY]);
    assert_eq!(
        std::str::from_utf8(&entry).unwrap().trim_end(),
        format!("H {mode:06o} {id} 0\t{STORY}"),
        "story index entry disagrees with HEAD",
    );
    git_ok(
        sor,
        &[
            "update-index",
            "--cacheinfo",
            &format!("{mode:06o},{id},{STORY}"),
        ],
    );
    git_ok(sor, &["update-index", "-q", "--refresh"]);
}

fn check_status(sor: &Sor, parent: Option<&Verified>) {
    let empty = GitEntries::new();
    let tracked = parent.map_or(&empty, |commit| &commit.leaves);
    let mut working = BTreeMap::new();
    working_files(&sor.work(), "", &mut working);
    let clean_story = tracked
        .get(STORY)
        .filter(|(_, blob)| working.get(STORY) == Some(blob));
    let mut expected = Vec::new();
    for (path, (_, blob)) in tracked {
        match working.remove(path) {
            None => expected.push(format!(" D {path}")),
            Some(id) if id != *blob => expected.push(format!(" M {path}")),
            Some(_) => {}
        }
    }
    for path in working.keys() {
        if !path.ends_with(".ignored") && !path.ends_with(".local") {
            expected.push(format!("?? {path}"));
        }
    }
    let mut output = status_porcelain(sor);
    let modified_story = format!(" M {STORY}");
    if let Some((mode, blob)) = clean_story.filter(|_| {
        output
            .split(|byte| *byte == 0)
            .any(|row| row == modified_story.as_bytes())
    }) {
        refresh_story_stat(sor, *mode, blob);
        output = status_porcelain(sor);
    }
    expected.sort_unstable();
    let mut actual: Vec<_> = std::str::from_utf8(&output)
        .unwrap()
        .split_terminator('\0')
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        expected.iter().map(String::as_str).collect::<Vec<_>>(),
        "Git porcelain disagrees with the working bytes",
    );
}

fn actual_commits(sor: &Sor) -> HashSet<GitId> {
    let catalog = git_ok(
        sor,
        &[
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objecttype) %(objectname)",
        ],
    );
    std::str::from_utf8(&catalog)
        .unwrap()
        .lines()
        .filter_map(|row| row.strip_prefix("commit ").map(oid))
        .collect()
}

struct Oracle<'a> {
    sor: &'a Sor,
    protected: Refs,
    observed: Option<Observed>,
    head: HeadState,
    verified: HashMap<ObjectId, Verified>,
}

impl Oracle<'_> {
    fn check(&mut self, step: &str) -> Option<ObjectId> {
        // These repositories never get a commit-graph or multi-pack index, so
        // skip the two verify processes fsck would start for them.
        git_ok(
            self.sor,
            &[
                "-c",
                "core.commitGraph=false",
                "-c",
                "core.multiPackIndex=false",
                "fsck",
                "--strict",
            ],
        );
        let repo = Repo::open(&self.sor.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let view: View = load(&repo, index.current_view().unwrap());
        let working: Change = load(&repo, &view.working_copy);
        let exportable = exportable(&repo, &view, &working);

        let mut recorded = HashSet::new();
        let mut ids = HashSet::new();
        let mut last_sync = None;
        for sync in sync_records(&repo, &index) {
            for id in &sync.commits {
                let commit: GitCommitRecord = load(&repo, id);
                assert!(
                    recorded.insert(commit.revision.clone()),
                    "revision exported twice",
                );
                assert!(
                    ids.insert(commit.id.clone()),
                    "commit used by multiple revisions",
                );
                assert_ne!(
                    commit.revision, view.working_copy,
                    "working-copy revision exported",
                );
                if let Some(previous) = self.verified.get(&commit.revision) {
                    assert_eq!(previous.id, commit.id);
                } else {
                    assert!(
                        exportable.contains(&commit.revision),
                        "non-exportable revision"
                    );
                    let verified = verify_commit(
                        self.sor,
                        &repo,
                        &self.verified,
                        self.observed.as_ref(),
                        &commit,
                    );
                    self.verified.insert(commit.revision, verified);
                }
            }
            last_sync = Some(sync);
        }
        assert!(
            exportable.is_subset(&recorded),
            "{step}: exportable revision missing"
        );
        assert_eq!(
            actual_commits(self.sor),
            ids,
            "{step}: Git contains missing or unrecorded commits, including dangling ones",
        );

        let managed: Refs = view
            .branches()
            .iter()
            .map(|(name, id)| (ref_name(name), self.verified[id].id.clone()))
            .collect();
        let mut expected = self.protected.clone();
        expected.extend(managed.clone());
        assert_eq!(
            actual_refs(self.sor),
            expected,
            "{step}: refs disagree with the View",
        );
        let first = working.parents.first();
        let parent = first.map(|id| &self.verified[id]);
        self.head = check_head(self.sor, &self.head, parent, &managed);
        let sync = last_sync.expect("colocated command must have recorded a sync point");
        assert_eq!(sync.head, self.head);
        assert_eq!(
            sync.refs(),
            managed
                .into_iter()
                .map(|(name, id)| (name.into_bytes(), id))
                .collect::<Vec<_>>(),
        );
        check_status(self.sor, parent);
        first.cloned()
    }
}

/// The base has no branch CLI. Record a signed branch-only View edit before
/// running the ordinary writing `ord status` command to snapshot and export it.
fn move_branches(sor: &Sor, anchor: &ObjectId, remove_main: bool) {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (mut index, _) = OpIndex::open(&repo).unwrap();
    let view: View = load(&repo, index.current_view().unwrap());
    let working: Change = load(&repo, &view.working_copy);
    let revision = put(
        &repo,
        &Change {
            predecessors: vec![view.working_copy.clone()],
            ..working
        },
    );
    let mut branches = view.branches().to_vec();
    branches.retain(|(name, _)| name.as_slice() != b"main");
    if !remove_main {
        branches.push((b"main".to_vec(), anchor.clone()));
    }
    branches.push((b"parked:topic:2".to_vec(), anchor.clone()));
    let next = View::new(revision.clone(), branches).unwrap();
    let signer = device_signer(&repo, &KeyStore::file(sor.key_dir()), &mut Vec::new()).unwrap();
    record(
        &repo,
        &mut index,
        &signer,
        op_type::RESTORE,
        &next,
        &[revision],
        None,
    )
    .unwrap();
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Save,
    Restore,
    Move,
}

fn edit(sor: &Sor, position: usize, input: u64) {
    let story = sor.work().join(STORY);
    match input % 3 {
        0 => match fs::read_to_string(&story) {
            Ok(bytes) => {
                let lf = bytes.replace("\r\n", "\n");
                let edited = if lf == bytes {
                    lf.replace('\n', "\r\n")
                } else {
                    lf
                };
                fs::write(&story, edited).unwrap();
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => panic!("read {STORY}: {error}"),
        },
        1 => fs::write(story, format!("edit {position}\r\n{input:x}\n")).unwrap(),
        _ => match fs::remove_file(story) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => panic!("remove {STORY}: {error}"),
        },
    }
    fs::write(
        sor.work().join(format!("draft {position}.txt")),
        format!("{input:x}\r\n"),
    )
    .unwrap();
}

/// Runs one seeded case in `ord`, a fresh environment.
fn run_case(seed: u64, sor: Sor) {
    use Step::{Move, Restore, Save};
    const ORDERS: [[Step; 3]; 6] = [
        [Save, Restore, Move],
        [Save, Move, Restore],
        [Restore, Save, Move],
        [Restore, Move, Save],
        [Move, Save, Restore],
        [Move, Restore, Save],
    ];
    let seeded = seed.rotate_right(8).is_multiple_of(4);
    let (protected, observed) = setup(&sor, seeded);
    let head = if seeded {
        HeadState::Attached(TOPIC.as_bytes().to_vec())
    } else {
        HeadState::Unborn(MAIN.as_bytes().to_vec())
    };
    let mut oracle = Oracle {
        sor: &sor,
        protected,
        observed,
        head,
        verified: HashMap::new(),
    };

    sor_ok(&sor, &["restore", "--from", "@"]);
    oracle.check("initial restore");
    fs::create_dir(sor.work().join("stable")).unwrap();
    for (name, bytes) in [
        (".gitattributes", ATTRIBUTES),
        (".gitignore", b"*.ignored\n"),
        ("stable/keep.txt", b"keep these CRLFs\r\n"),
        ("scratch.ignored", b"ignored by .gitignore\n"),
        ("scratch.local", b"ignored by info/exclude\n"),
    ] {
        fs::write(sor.work().join(name), bytes).unwrap();
    }
    fs::write(sor.work().join(STORY), format!("first {seed:x}\r\n")).unwrap();
    sor_ok(&sor, &["save", "-m", "first"]);
    let anchor = oracle.check("first save").unwrap();

    let mut story_in_parent = true;
    let order = ORDERS[usize::try_from(seed % 6).unwrap()];
    for (position, step) in order.into_iter().enumerate() {
        let input = seed.rotate_right(u32::try_from(13 * (position + 1)).unwrap());
        edit(&sor, position, input);
        match step {
            Save => {
                sor_ok(&sor, &["save", "--allow-empty", "-m", "next"]);
                story_in_parent = sor.work().join(STORY).exists();
            }
            Restore => {
                let path = if input & 1 == 0 && (story_in_parent || sor.work().join(STORY).exists())
                {
                    STORY
                } else {
                    "stable/keep.txt"
                };
                sor_ok(&sor, &["restore", "--from", "@-", path]);
            }
            Move => {
                move_branches(&sor, &anchor, input & 1 == 0);
                sor_ok(&sor, &["status"]);
            }
        }
        oracle.check(&format!("seed {seed:#018x}, step {position}: {step:?}"));
    }
}

#[test]
fn crlf_only_edit_after_save_and_restore_is_clean() {
    run_case(8_475_185_118_070_501_896, Sor::new("git-export"));
}

const EXPORT_SHARD_SEEDS: [u64; 8] = [
    0xbf38_126d_e450_97ca,
    0x45c9_fea0_8361_d27b,
    0x81e4_5a30_69cf_0b28,
    0x2a70_d693_ce18_5bf4,
    0x7c19_4e82_b50a_3d6f,
    0xd3a6_08f1_942e_75c1,
    0x59b2_e74c_018d_f63a,
    0x1e84_c35b_7a90_42ed,
];

fn exported_history_is_what_git_expects_shard(shard: usize) {
    let count = u32::try_from(
        common::shard_indices(common::cases(100), shard, EXPORT_SHARD_SEEDS.len()).len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let keys = Sor::key_holder("git-export-keys");
    common::run_property_shard(
        count,
        EXPORT_SHARD_SEEDS[shard],
        || any::<u64>().no_shrink(),
        |&seed| {
            run_case(seed, Sor::sharing_keys("git-export", &keys));
            Ok(())
        },
    )
    .unwrap_or_else(|failure| panic!("{failure}"));
}

// Feature: m3-colocated-git, Property 7: Exported history is what Git expects
//
// 100 cases across 8 shards, sharing one Device_Key per shard and run in parallel.
#[test]
fn exported_history_is_what_git_expects_shard_0() {
    exported_history_is_what_git_expects_shard(0);
}

#[test]
fn exported_history_is_what_git_expects_shard_1() {
    exported_history_is_what_git_expects_shard(1);
}

#[test]
fn exported_history_is_what_git_expects_shard_2() {
    exported_history_is_what_git_expects_shard(2);
}

#[test]
fn exported_history_is_what_git_expects_shard_3() {
    exported_history_is_what_git_expects_shard(3);
}

#[test]
fn exported_history_is_what_git_expects_shard_4() {
    exported_history_is_what_git_expects_shard(4);
}

#[test]
fn exported_history_is_what_git_expects_shard_5() {
    exported_history_is_what_git_expects_shard(5);
}

#[test]
fn exported_history_is_what_git_expects_shard_6() {
    exported_history_is_what_git_expects_shard(6);
}

#[test]
fn exported_history_is_what_git_expects_shard_7() {
    exported_history_is_what_git_expects_shard(7);
}
